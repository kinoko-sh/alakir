import { useEffect, useMemo, useRef, useState } from 'react';
import { useNavigate } from '@tanstack/react-router';
import { useQuery } from '@tanstack/react-query';
import { apiFetch } from '../api/client';
import type { CiRepoState, ClusterState, DoShardStatus } from '../api/generated';
import { queryKeys } from '../api/queries';
import { buildApps } from '../lib/apps';
import {
  buildPaletteIndex,
  filterPaletteItems,
  type GotoItem,
} from '../lib/commandPalette';

export function CommandPalette({
  open,
  onClose,
  activeAppId,
  state,
  shards,
}: {
  open: boolean;
  onClose: () => void;
  activeAppId: string | null;
  state: ClusterState | null | undefined;
  shards: DoShardStatus[] | undefined;
}) {
  const navigate = useNavigate();
  const inputRef = useRef<HTMLInputElement>(null);
  const listRef = useRef<HTMLDivElement>(null);
  const [query, setQuery] = useState('');
  const [scopeId, setScopeId] = useState<string | null>(null);
  const [cursor, setCursor] = useState(0);

  // Only fetch CI repos while palette is open (cached via shared queryKey).
  const ciReposQuery = useQuery({
    queryKey: queryKeys.ciRepos,
    enabled: open,
    queryFn: ({ signal }) => apiFetch<CiRepoState[]>('GET', '/v1/ci/repos', undefined, signal),
    staleTime: 10_000,
  });

  // Always include internal apps (_ci, _temporal) in the palette index.
  const allApps = useMemo(
    () => buildApps(state, shards, { showInternal: true }),
    [state, shards],
  );

  const index = useMemo(
    () =>
      buildPaletteIndex({
        apps: allApps,
        activeAppId,
        state,
        shards,
        ciRepos: ciReposQuery.data,
      }),
    [allApps, activeAppId, state, shards, ciReposQuery.data],
  );

  const activeScope = scopeId ? index.scopes[scopeId] ?? null : null;
  const sourceItems = activeScope ? activeScope.items : index.rootItems;
  const results = useMemo(() => filterPaletteItems(sourceItems, query, 36), [sourceItems, query]);

  useEffect(() => {
    if (open) {
      setQuery('');
      setScopeId(null);
      setCursor(0);
      requestAnimationFrame(() => inputRef.current?.focus());
    }
  }, [open]);

  useEffect(() => {
    setCursor(0);
  }, [query, scopeId]);

  useEffect(() => {
    if (!open) return;
    const el = listRef.current?.querySelector<HTMLElement>(`[data-cmdk-idx="${cursor}"]`);
    el?.scrollIntoView({ block: 'nearest' });
  }, [cursor, open]);

  if (!open) return null;

  const activate = (item: GotoItem) => {
    onClose();
    void navigate({
      to: item.target.to as never,
      params: item.target.params as never,
      search: item.target.search as never,
    });
  };

  const drillInto = (item: GotoItem) => {
    if (!item.scopeId || !index.scopes[item.scopeId]) return;
    setScopeId(item.scopeId);
    setQuery('');
    setCursor(0);
    inputRef.current?.focus();
  };

  const handleKeyDown = (e: React.KeyboardEvent<HTMLInputElement>) => {
    if (e.key === 'Escape') {
      e.preventDefault();
      onClose();
      return;
    }
    if (e.key === 'ArrowDown' || (e.ctrlKey && e.key === 'n')) {
      e.preventDefault();
      setCursor((c) => (results.length ? (c + 1) % results.length : 0));
      return;
    }
    if (e.key === 'ArrowUp' || (e.ctrlKey && e.key === 'p')) {
      e.preventDefault();
      setCursor((c) => (results.length ? (c - 1 + results.length) % results.length : 0));
      return;
    }
    if (e.key === 'Enter') {
      e.preventDefault();
      const sel = results[cursor];
      if (sel) activate(sel);
      return;
    }
    if (e.key === 'Tab' || (e.key === 'ArrowRight' && e.currentTarget.selectionStart === query.length)) {
      const sel = results[cursor];
      if (sel?.scopeId && index.scopes[sel.scopeId]) {
        e.preventDefault();
        drillInto(sel);
      }
      return;
    }
    if (
      (e.key === 'Backspace' && query === '' && scopeId) ||
      (e.key === 'ArrowLeft' && query === '' && scopeId)
    ) {
      e.preventDefault();
      setScopeId(null);
      setCursor(0);
    }
  };

  // Group contiguous sections for clean headers while preserving rank order.
  let lastSec = '';

  return (
    <div
      className="modal-bg cmdk-bg"
      onClick={(e) => {
        if (e.target === e.currentTarget) onClose();
      }}
    >
      <div className="cmdk" role="dialog" aria-modal="true" aria-label="Universal Goto Palette">
        <div className="cmdk-head">
          <span className="cmdk-icon mono">⌘</span>
          {activeScope && (
            <button
              type="button"
              className="cmdk-scope"
              title="Back to all (Backspace)"
              onClick={() => {
                setScopeId(null);
                inputRef.current?.focus();
              }}
            >
              {activeScope.label} <span>×</span>
            </button>
          )}
          <input
            ref={inputRef}
            type="text"
            className="cmdk-input"
            value={query}
            onChange={(e) => setQuery(e.target.value)}
            onKeyDown={handleKeyDown}
            placeholder={
              activeScope
                ? `Filter ${activeScope.label} sub-areas…`
                : 'Go to app, sub-area, database, CI run, stream, node…'
            }
          />
          <kbd className="cmdk-kbd">Esc</kbd>
        </div>

        <div className="cmdk-list" ref={listRef}>
          {results.length === 0 ? (
            <div className="cmdk-empty">
              No matches for <b>“{query}”</b>
              {activeScope ? ` in ${activeScope.label}` : ''}.
            </div>
          ) : (
            results.map((item, idx) => {
              const showSec = item.section !== lastSec;
              lastSec = item.section;
              const isSel = idx === cursor;
              const hasSub = !!(item.scopeId && index.scopes[item.scopeId]);
              return (
                <div key={item.id}>
                  {showSec && <div className="cmdk-sec">{item.section}</div>}
                  <div
                    data-cmdk-idx={idx}
                    className={`cmdk-row${isSel ? ' active' : ''}`}
                    onMouseEnter={() => setCursor(idx)}
                    onClick={() => activate(item)}
                  >
                    <div className="cmdk-row-main">
                      <span className="cmdk-row-title">{item.title}</span>
                      {item.subtitle && <span className="cmdk-row-sub">{item.subtitle}</span>}
                    </div>
                    <div className="cmdk-row-right">
                      {item.badge && <span className="cmdk-badge">{item.badge}</span>}
                      {hasSub && (
                        <button
                          type="button"
                          className="cmdk-sub-btn"
                          title="Open sub-areas (Tab)"
                          onClick={(e) => {
                            e.stopPropagation();
                            drillInto(item);
                          }}
                        >
                          Tab ▸
                        </button>
                      )}
                    </div>
                  </div>
                </div>
              );
            })
          )}
        </div>

        <div className="cmdk-foot">
          <span>
            <kbd>↑↓</kbd> navigate
          </span>
          <span>
            <kbd>↵</kbd> open
          </span>
          <span>
            <kbd>Tab</kbd> sub-areas
          </span>
          {activeScope && (
            <span>
              <kbd>⌫</kbd> back
            </span>
          )}
          <span style={{ marginLeft: 'auto' }}>
            <kbd>⌘K</kbd> / <kbd>Ctrl K</kbd>
          </span>
        </div>
      </div>
    </div>
  );
}
