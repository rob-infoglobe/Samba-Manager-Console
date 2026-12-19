import React, { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import { ArrowDown, ArrowUp, ArrowUpDown, ChevronLeft, ChevronRight, Search, X } from 'lucide-react';

export const PAGE_SIZE = 100;

export type SortDir = 'asc' | 'desc';

export type SortValue = string | number | boolean | null | undefined;

export function sortRows<T>(
  rows: T[],
  sortKey: string,
  sortDir: SortDir,
  getValue: (row: T, key: string) => SortValue
): T[] {
  if (!sortKey) return rows;
  const dir = sortDir === 'desc' ? -1 : 1;
  return [...rows].sort((a, b) => {
    const av = getValue(a, sortKey);
    const bv = getValue(b, sortKey);
    const aEmpty = av === null || av === undefined || av === '';
    const bEmpty = bv === null || bv === undefined || bv === '';
    if (aEmpty && bEmpty) return 0;
    if (aEmpty) return 1;
    if (bEmpty) return -1;
    if (typeof av === 'number' && typeof bv === 'number') return (av - bv) * dir;
    if (typeof av === 'boolean' && typeof bv === 'boolean') return (Number(av) - Number(bv)) * dir;
    return String(av).localeCompare(String(bv), undefined, { numeric: true, sensitivity: 'base' }) * dir;
  });
}

export function SortableHeader({
  label,
  sortKey,
  activeKey,
  sortDir,
  onSort,
  align = 'left',
  className = '',
}: {
  label: string;
  sortKey: string;
  activeKey: string;
  sortDir: SortDir;
  onSort: (key: string) => void;
  align?: 'left' | 'right';
  className?: string;
}) {
  const active = activeKey === sortKey;
  const ariaSort = active ? (sortDir === 'asc' ? 'ascending' : 'descending') : 'none';
  return (
    <th
      scope="col"
      aria-sort={ariaSort}
      className={`px-5 py-3 text-xs font-semibold uppercase tracking-wider text-[#64748B] whitespace-nowrap ${
        align === 'right' ? 'text-right' : 'text-left'
      } ${className}`}
    >
      <button
        type="button"
        onClick={() => onSort(sortKey)}
        className={`inline-flex items-center gap-1.5 uppercase tracking-wider hover:text-[#0F172A] transition-colors cursor-pointer select-none ${
          active ? 'text-[#0066CC]' : 'text-[#64748B]'
        } ${align === 'right' ? 'flex-row-reverse' : ''}`}
      >
        <span>{label}</span>
        {active ? (
          sortDir === 'asc' ? (
            <ArrowUp className="h-3.5 w-3.5 shrink-0" />
          ) : (
            <ArrowDown className="h-3.5 w-3.5 shrink-0" />
          )
        ) : (
          <ArrowUpDown className="h-3.5 w-3.5 shrink-0 opacity-45" />
        )}
      </button>
    </th>
  );
}

export function TableSearchInput({
  value,
  onChange,
  placeholder = 'Search table...',
  className = 'w-full sm:w-80',
}: {
  value: string;
  onChange: (value: string) => void;
  placeholder?: string;
  className?: string;
}) {
  return (
    <div className={`relative ${className}`}>
      <Search className="h-4 w-4 text-[#94A3B8] absolute left-3 top-1/2 -translate-y-1/2 pointer-events-none" />
      <input
        type="text"
        value={value}
        onChange={(e) => onChange(e.target.value)}
        placeholder={placeholder}
        className="w-full h-9 rounded-md border border-[#CBD5E1] bg-white pl-9 pr-8 text-sm text-[#0F172A] placeholder:text-[#94A3B8] focus:border-[#0066CC] focus:outline-none focus:ring-2 focus:ring-[#0066CC]/20"
      />
      {value ? (
        <button
          type="button"
          onClick={() => onChange('')}
          aria-label="Clear search"
          className="absolute right-2 top-1/2 -translate-y-1/2 rounded p-0.5 text-[#94A3B8] hover:text-[#475569] cursor-pointer"
        >
          <X className="h-3.5 w-3.5" />
        </button>
      ) : null}
    </div>
  );
}

export function useSortState(defaultKey: string, defaultDir: SortDir = 'asc') {
  const [sortKey, setSortKey] = useState(defaultKey);
  const [sortDir, setSortDir] = useState<SortDir>(defaultDir);

  const toggleSort = useCallback((key: string) => {
    setSortKey((prevKey) => {
      if (prevKey === key) {
        setSortDir((prevDir) => (prevDir === 'asc' ? 'desc' : 'asc'));
        return prevKey;
      }
      setSortDir('asc');
      return key;
    });
  }, []);

  return { sortKey, sortDir, toggleSort };
}

export function useScrollSentinel(
  onIntersect: () => void,
  enabled: boolean
): React.RefObject<HTMLDivElement | null> {
  const ref = useRef<HTMLDivElement | null>(null);
  const callbackRef = useRef(onIntersect);
  callbackRef.current = onIntersect;

  useEffect(() => {
    if (!enabled) return;
    const node = ref.current;
    if (!node || typeof IntersectionObserver === 'undefined') return;
    const observer = new IntersectionObserver(
      (entries) => {
        if (entries.some((entry) => entry.isIntersecting)) {
          callbackRef.current();
        }
      },
      { rootMargin: '200px 0px' }
    );
    observer.observe(node);
    return () => observer.disconnect();
  }, [enabled]);

  return ref;
}

export function useClientTable<T>(
  rows: T[],
  options: {
    defaultSortKey: string;
    defaultSortDir?: SortDir;
    getValue: (row: T, key: string) => SortValue;
    pageSize?: number;
    resetKey?: string;
  }
) {
  const pageSize = options.pageSize ?? PAGE_SIZE;
  const { sortKey, sortDir, toggleSort } = useSortState(options.defaultSortKey, options.defaultSortDir ?? 'asc');
  const [startOffset, setStartOffset] = useState(0);
  const [windowSize, setWindowSize] = useState(pageSize);

  const sorted = useMemo(
    () => sortRows(rows, sortKey, sortDir, options.getValue),
    [rows, sortKey, sortDir, options.getValue]
  );

  useEffect(() => {
    setStartOffset(0);
    setWindowSize(pageSize);
  }, [options.resetKey, sortKey, sortDir, pageSize]);

  useEffect(() => {
    if (startOffset >= sorted.length && sorted.length > 0) {
      setStartOffset(Math.max(0, Math.floor((sorted.length - 1) / pageSize) * pageSize));
      setWindowSize(pageSize);
    }
  }, [sorted.length, startOffset, pageSize]);

  const total = sorted.length;
  const visibleRows = useMemo(
    () => sorted.slice(startOffset, startOffset + windowSize),
    [sorted, startOffset, windowSize]
  );
  const endOffset = startOffset + visibleRows.length;
  const hasMore = endOffset < total;
  const currentPage = Math.floor(startOffset / pageSize) + 1;
  const totalPages = Math.max(1, Math.ceil(total / pageSize));

  const loadMore = useCallback(() => {
    setWindowSize((prev) => Math.min(prev + pageSize, Math.max(pageSize, total - startOffset)));
  }, [pageSize, total, startOffset]);

  const goToPage = useCallback(
    (page: number) => {
      const clamped = Math.max(1, Math.min(page, totalPages));
      setStartOffset((clamped - 1) * pageSize);
      setWindowSize(pageSize);
    },
    [pageSize, totalPages]
  );

  const sentinelRef = useScrollSentinel(loadMore, hasMore);

  return {
    visibleRows,
    total,
    startOffset,
    endOffset,
    hasMore,
    currentPage,
    totalPages,
    pageSize,
    sortKey,
    sortDir,
    toggleSort,
    loadMore,
    goToPage,
    sentinelRef,
  };
}

export function TableFooter({
  startOffset,
  visibleCount,
  total,
  hasMore,
  loadingMore = false,
  pageSize = PAGE_SIZE,
  currentPage,
  totalPages,
  onLoadMore,
  onGoToPage,
  sentinelRef,
}: {
  startOffset: number;
  visibleCount: number;
  total: number;
  hasMore: boolean;
  loadingMore?: boolean;
  pageSize?: number;
  currentPage?: number;
  totalPages?: number;
  onLoadMore?: () => void;
  onGoToPage?: (page: number) => void;
  sentinelRef?: React.RefObject<HTMLDivElement | null>;
}) {
  if (total === 0) return null;
  const start = startOffset + 1;
  const end = Math.min(total, startOffset + visibleCount);
  const computedPages = totalPages ?? Math.max(1, Math.ceil(total / pageSize));
  const computedPage = currentPage ?? Math.floor(startOffset / pageSize) + 1;

  return (
    <div className="border-t border-[#E2E8F0] bg-[#F9FAFB] px-5 py-2.5">
      <div className="flex flex-wrap items-center justify-between gap-3 text-xs text-[#64748B]">
        <div className="font-mono tabular-nums whitespace-nowrap">
          Showing {start}–{end} of {total}
          {loadingMore ? <span className="ml-2 font-sans text-[#0066CC]">Loading next {pageSize}...</span> : null}
        </div>
        <div className="flex items-center gap-2">
          {hasMore && onLoadMore ? (
            <button
              type="button"
              onClick={onLoadMore}
              disabled={loadingMore}
              className="rounded border border-[#CBD5E1] bg-white px-2.5 py-1 text-xs font-medium text-[#0F172A] hover:bg-[#F8FAFC] disabled:opacity-50 whitespace-nowrap cursor-pointer"
            >
              Load next {Math.min(pageSize, total - end)}
            </button>
          ) : null}
          {computedPages > 1 && onGoToPage ? (
            <div className="inline-flex items-center gap-1">
              <button
                type="button"
                onClick={() => onGoToPage(computedPage - 1)}
                disabled={computedPage <= 1}
                aria-label="Previous page"
                className="inline-flex h-7 w-7 items-center justify-center rounded border border-[#CBD5E1] bg-white text-[#475569] hover:bg-[#F8FAFC] disabled:opacity-40 disabled:cursor-not-allowed cursor-pointer"
              >
                <ChevronLeft className="h-3.5 w-3.5" />
              </button>
              <span className="px-2 font-mono tabular-nums text-[#0F172A] whitespace-nowrap">
                {computedPage} / {computedPages}
              </span>
              <button
                type="button"
                onClick={() => onGoToPage(computedPage + 1)}
                disabled={computedPage >= computedPages}
                aria-label="Next page"
                className="inline-flex h-7 w-7 items-center justify-center rounded border border-[#CBD5E1] bg-white text-[#475569] hover:bg-[#F8FAFC] disabled:opacity-40 disabled:cursor-not-allowed cursor-pointer"
              >
                <ChevronRight className="h-3.5 w-3.5" />
              </button>
            </div>
          ) : null}
        </div>
      </div>
      {sentinelRef && hasMore ? <div ref={sentinelRef} className="h-1 w-full" aria-hidden="true" /> : null}
    </div>
  );
}
