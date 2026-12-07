import { useMemo, useState } from 'react';
import { useNavigate, useParams, useSearch } from '@tanstack/react-router';
import { useQuery } from '@tanstack/react-query';
import { apiFetch } from '../api/client';
import type { LogsResponse } from '../api/generated';
import { queryKeys } from '../api/queries';
import { shortComponentLabel } from '../lib/apps';
import { AppCrumb, useResolvedApp } from '../components/AppCrumb';
import { EmptyState, Panel } from '../components/Primitives';
import { useTopbar } from '../components/Shell';

export interface ParsedLogLine {
  alloc: string;
  lvl: 'ERR' | 'WARN' | 'INFO';
  text: string;
}

export function parseAndFilterServiceLogs(
  raw: Record<string, string> | undefined,
  level: 'ALL' | 'WARN' | 'ERR',
  q: string,
): { allCount: number; matched: ParsedLogLine[] } {
  const lines: ParsedLogLine[] = [];
  for (const [allocId, text] of Object.entries(raw ?? {})) {
    const rawLines = String(text ?? '').split('\n');
    for (let i = rawLines.length - 1; i >= 0; i--) {
      const ln = rawLines[i];
      if (!ln.trim()) continue;
      const low = ln.toLowerCase();
      const lvl: ParsedLogLine['lvl'] =
        low.includes('level=error') || low.includes(' err=') || low.includes('error')
          ? 'ERR'
          : low.includes('level=warn') || low.includes('warn')
            ? 'WARN'
            : 'INFO';
      lines.push({ alloc: allocId, lvl, text: ln });
    }
  }
  const needle = q.trim().toLowerCase();
  const matched = lines.filter(
    (l) =>
      (level === 'ALL' ||
        (level === 'ERR' && l.lvl === 'ERR') ||
        (level === 'WARN' && (l.lvl === 'WARN' || l.lvl === 'ERR'))) &&
      (!needle || l.text.toLowerCase().includes(needle) || l.alloc.toLowerCase().includes(needle)),
  );
  return { allCount: lines.length, matched };
}

export function AppLogsPage() {
  const { appId } = useParams({ from: '/apps/$appId/logs' });
  const search = useSearch({ from: '/apps/$appId/logs' });
  const navigate = useNavigate({ from: '/apps/$appId/logs' });
  const { app, isLoading } = useResolvedApp(appId);

  const [level, setLevel] = useState<'ALL' | 'WARN' | 'ERR'>('ALL');
  const [lineLimit, setLineLimit] = useState(250);

  const activeSvc = useMemo(() => {
    if (!app || app.services.length === 0) return null;
    if (search.svc) {
      const found = app.services.find((s) => s.name === search.svc);
      if (found) return found;
    }
    return app.services[0];
  }, [app, search.svc]);

  const allocFilter = search.alloc ?? 'all';
  const live = !!search.live;

  const logsQuery = useQuery({
    queryKey: [...queryKeys.logs(activeSvc?.name ?? '', allocFilter), lineLimit],
    enabled: !!activeSvc,
    queryFn: ({ signal }) => {
      const qs = new URLSearchParams({ lines: String(lineLimit) });
      if (allocFilter && allocFilter !== 'all') qs.set('alloc', allocFilter);
      return apiFetch<LogsResponse>(
        'GET',
        `/v1/logs/${encodeURIComponent(activeSvc!.name)}?${qs.toString()}`,
        undefined,
        signal,
      );
    },
    refetchInterval: live ? 2000 : false,
    refetchIntervalInBackground: false,
  });

  const crumb = useMemo(() => <AppCrumb app={app} appId={appId} tail="Log Explorer" />, [app, appId]);
  const actions = useMemo(
    () => (
      <>
        <button type="button" className="btn" onClick={() => void logsQuery.refetch()}>
          Refresh
        </button>
        <button
          type="button"
          className={`btn${live ? ' btn-ink' : ''}`}
          onClick={() =>
            void navigate({
              search: (prev) => ({ ...prev, live: live ? undefined : true }),
              replace: true,
            })
          }
        >
          {live ? '● Live Tail ON' : 'Live Tail'}
        </button>
      </>
    ),
    [live, logsQuery, navigate],
  );
  useTopbar(crumb, actions);

  if (!app) {
    return <EmptyState>{isLoading ? 'Loading…' : `App "${appId}" not found.`}</EmptyState>;
  }
  if (!activeSvc) {
    return <EmptyState>Log explorer is available for deployed Nix/systemd services.</EmptyState>;
  }

  const svcAllocs = app.allocs.filter((al) => al.service === activeSvc.name);
  const { allCount, matched } = parseAndFilterServiceLogs(
    logsQuery.data?.logs as Record<string, string> | undefined,
    level,
    search.q ?? '',
  );

  return (
    <Panel>
      <div className="toolbar">
        <div className="toolbar-left">
          <input
            type="text"
            className="search-input"
            style={{ width: 280 }}
            placeholder="Search logs across instances…"
            value={search.q ?? ''}
            onChange={(e) => {
              const val = e.target.value;
              void navigate({
                search: (prev) => ({ ...prev, q: val || undefined }),
                replace: true,
              });
            }}
          />
          {app.services.length > 1 && (
            <select
              value={activeSvc.name}
              onChange={(e) =>
                void navigate({
                  search: (prev) => ({ ...prev, svc: e.target.value, alloc: undefined }),
                  replace: true,
                })
              }
            >
              {app.services.map((s) => (
                <option key={s.name} value={s.name}>
                  {shortComponentLabel(s.name, app.groupName, app.envName)}
                </option>
              ))}
            </select>
          )}
          <select
            value={allocFilter}
            onChange={(e) => {
              const val = e.target.value;
              void navigate({
                search: (prev) => ({ ...prev, alloc: val === 'all' ? undefined : val }),
                replace: true,
              });
            }}
          >
            <option value="all">All instances ({svcAllocs.length})</option>
            {svcAllocs.map((al) => (
              <option key={al.id} value={String(al.id)}>
                alloc-{al.id} (node-{al.node_id})
              </option>
            ))}
          </select>
          <select value={level} onChange={(e) => setLevel(e.target.value as 'ALL' | 'WARN' | 'ERR')}>
            <option value="ALL">All levels</option>
            <option value="WARN">WARN + ERROR</option>
            <option value="ERR">ERROR only</option>
          </select>
          <select value={lineLimit} onChange={(e) => setLineLimit(Number(e.target.value))}>
            {[100, 250, 500].map((n) => (
              <option key={n} value={n}>
                Last {n} lines
              </option>
            ))}
          </select>
        </div>
        <div className="toolbar-right">
          <span className="mono mut" style={{ fontSize: 11.5 }}>
            {matched.length} / {allCount} lines
          </span>
        </div>
      </div>

      <div className="log-viewport">
        {logsQuery.error ? (
          <div style={{ padding: 18, color: '#ffd4d0' }}>
            {logsQuery.error instanceof Error ? logsQuery.error.message : String(logsQuery.error)}
          </div>
        ) : matched.length === 0 ? (
          <div style={{ padding: 18, color: '#8da5bc' }}>
            {logsQuery.isFetching ? 'Fetching journald logs…' : 'No matching log lines.'}
          </div>
        ) : (
          matched.map((l, i) => (
            <div
              key={`${l.alloc}-${i}`}
              className={`log-row${l.lvl === 'ERR' ? ' err' : l.lvl === 'WARN' ? ' warn' : ''}`}
            >
              <span style={{ color: '#8ec5ff' }}>{l.alloc}</span>
              <span>{l.text}</span>
            </div>
          ))
        )}
      </div>
    </Panel>
  );
}
