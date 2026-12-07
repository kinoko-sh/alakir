import { useMemo } from 'react';
import { Link, useNavigate, useParams, useSearch } from '@tanstack/react-router';
import { useQuery, useQueryClient } from '@tanstack/react-query';
import { apiFetch } from '../api/client';
import type { DoObjectsPage, DoViewResponse } from '../api/generated';
import { queryKeys } from '../api/queries';
import { decodeBytesUtf8, fmtDurationMs } from '../lib/format';
import { AppCrumb, useResolvedApp } from '../components/AppCrumb';
import { Badge, CodeBlock, EmptyState, Panel, StatCard, useToast } from '../components/Primitives';
import { useTopbar } from '../components/Shell';

const PER_PAGE = 25;

export function AppWorkflowsPage() {
  const { appId } = useParams({ from: '/apps/$appId/workflows' });
  const search = useSearch({ from: '/apps/$appId/workflows' });
  const navigate = useNavigate({ from: '/apps/$appId/workflows' });
  const { app, isLoading } = useResolvedApp(appId);

  const cls = search.cls ?? 'Workflow';
  const stateFilter = search.state ?? 'ALL';
  const q = search.q ?? '';
  const page = search.page ?? 1;
  const offset = (page - 1) * PER_PAGE;

  const queryParams = useMemo(() => {
    const p: Record<string, string> = {
      worker: '_temporal',
      offset: String(offset),
      limit: String(PER_PAGE),
    };
    if (cls && cls !== 'ALL') p.class = cls;
    if (stateFilter && stateFilter !== 'ALL') {
      p.state = stateFilter === 'IDLE' ? 'hibernated' : stateFilter.toLowerCase();
    }
    const nsPrefix = app && !app.internal ? `${app.groupName}/` : '';
    const combinedQ = q.trim() ? q.trim() : nsPrefix;
    if (combinedQ) p.q = combinedQ;
    return p;
  }, [app, cls, stateFilter, q, offset]);

  const objectsQuery = useQuery({
    queryKey: queryKeys.doObjects(queryParams),
    enabled: !!app,
    queryFn: ({ signal }) => {
      const qs = new URLSearchParams(queryParams);
      return apiFetch<DoObjectsPage>('GET', `/v1/do/objects?${qs.toString()}`, undefined, signal);
    },
    refetchInterval: 4000,
    refetchIntervalInBackground: false,
  });

  const crumb = useMemo(() => <AppCrumb app={app} appId={appId} tail="Workflows" />, [app, appId]);
  const actions = useMemo(
    () => (
      <span className="mono mut" style={{ fontSize: 11.5 }}>
        gRPC :7233 · ns: {app?.groupName ?? appId}
      </span>
    ),
    [app?.groupName, appId],
  );
  useTopbar(crumb, actions);

  if (!app) {
    return <EmptyState>{isLoading ? 'Loading…' : `App "${appId}" not found.`}</EmptyState>;
  }

  const data = objectsQuery.data;
  const items = data?.items ?? [];
  const total = data?.total ?? 0;
  const pages = Math.max(1, Math.ceil(total / PER_PAGE));

  return (
    <>
      <div className="spark-grid-4">
        <StatCard label="Workflow Objects" delta=":7233" value={data?.total_all ?? app.workflows.length} sub={`namespace ${app.groupName}`} />
        <StatCard label="Active" delta="live" deltaTone="ok" value={data?.active_count ?? 0} sub="in DO shard memory" />
        <StatCard label="Hibernated" delta="S3" value={data?.hibernated_count ?? 0} sub="evicted to S3 packs" />
        <StatCard label="Armed Alarms" delta="durable" value={data?.alarms_count ?? 0} sub="timers & schedules" />
      </div>

      <div className="tabs">
        {(['Workflow', 'Schedule', 'TaskQueue', 'ALL'] as const).map((c) => (
          <button
            key={c}
            type="button"
            className={`tab${cls === c ? ' active' : ''}`}
            onClick={() =>
              void navigate({
                search: (prev) => ({ ...prev, cls: c, page: 1 }),
                replace: true,
              })
            }
          >
            {c === 'ALL' ? 'All Classes' : `${c}s`}
          </button>
        ))}
      </div>

      <Panel>
        <div className="toolbar">
          <div className="toolbar-left">
            <input
              type="text"
              className="search-input"
              placeholder="Search workflows by ID…"
              value={q}
              onChange={(e) => {
                const val = e.target.value;
                void navigate({
                  search: (prev) => ({ ...prev, q: val || undefined, page: 1 }),
                  replace: true,
                });
              }}
            />
            <div className="filter-pills">
              {(['ALL', 'ACTIVE', 'ALARMS', 'IDLE'] as const).map((st) => (
                <button
                  key={st}
                  type="button"
                  className={`fpill${stateFilter === st ? ' active' : ''}`}
                  onClick={() =>
                    void navigate({
                      search: (prev) => ({ ...prev, state: st === 'ALL' ? undefined : st, page: 1 }),
                      replace: true,
                    })
                  }
                >
                  {st === 'ALL' ? 'All' : st === 'ACTIVE' ? 'Active' : st === 'ALARMS' ? 'Alarms' : 'Hibernated'}
                </button>
              ))}
            </div>
          </div>
          <div className="toolbar-right">
            <button type="button" className="btn btn-sm" onClick={() => void objectsQuery.refetch()}>
              Refresh
            </button>
          </div>
        </div>

        <div className="table-wrap">
          <table>
            <thead>
              <tr>
                <th>Class</th>
                <th>Workflow / Entity ID</th>
                <th>LSN</th>
                <th>Alarms</th>
                <th>State</th>
                <th style={{ textAlign: 'right' }}>Inspect</th>
              </tr>
            </thead>
            <tbody>
              {items.length === 0 ? (
                <tr>
                  <td colSpan={6} className="mut">
                    {objectsQuery.isFetching ? 'Loading workflows…' : 'No matching Temporal objects.'}
                  </td>
                </tr>
              ) : (
                items.map((o) => (
                  <tr
                    key={o.key}
                    className="clickable"
                    onClick={() =>
                      void navigate({
                        to: '/apps/$appId/workflows/$wfCls/$wfId',
                        params: { appId, wfCls: o.class, wfId: o.id },
                      })
                    }
                  >
                    <td className="mono">{o.class}</td>
                    <td className="mono">
                      <strong>{o.id}</strong>
                    </td>
                    <td className="num">LSN {o.committed_lsn}</td>
                    <td className="num">{o.alarms_len}</td>
                    <td>
                      <Badge tone={o.owner ? 'ok' : 'mut'}>
                        {o.owner ? 'ACTIVE' : 'HIBERNATED'}
                      </Badge>
                    </td>
                    <td style={{ textAlign: 'right' }}>
                      <span className="mono" style={{ color: 'var(--accent)', fontSize: 12 }}>
                        Timeline →
                      </span>
                    </td>
                  </tr>
                ))
              )}
            </tbody>
          </table>
        </div>

        <div className="pager">
          <span>
            Showing {items.length} of {total} (page {page} / {pages})
          </span>
          <div style={{ display: 'flex', gap: 6 }}>
            <button
              type="button"
              className="btn btn-xs"
              disabled={page <= 1}
              onClick={() =>
                void navigate({ search: (prev) => ({ ...prev, page: Math.max(1, page - 1) }) })
              }
            >
              ← Prev
            </button>
            <button
              type="button"
              className="btn btn-xs"
              disabled={page >= pages}
              onClick={() =>
                void navigate({ search: (prev) => ({ ...prev, page: Math.min(pages, page + 1) }) })
              }
            >
              Next →
            </button>
          </div>
        </div>
      </Panel>
    </>
  );
}

interface TimelineSpan {
  id: string;
  label: string;
  kind: 'workflow' | 'activity' | 'ok' | 'bad';
  startMs: number;
  endMs: number;
  detail: string;
  raw: unknown;
}

export function extractWorkflowTimeline(parsed: Record<string, unknown> | null): TimelineSpan[] {
  if (!parsed) return [];
  const events = Array.isArray(parsed.history)
    ? (parsed.history as Array<Record<string, unknown>>)
    : Array.isArray(parsed.events)
      ? (parsed.events as Array<Record<string, unknown>>)
      : [];
  const baseMs = Number(parsed.started_at_ms ?? parsed.created_at_ms ?? events[0]?.ts_ms ?? 0);
  return events.map((ev, i) => {
    const id = String(ev.event_id ?? ev.id ?? i + 1);
    const kindStr = String(ev.kind ?? ev.type ?? ev.event_type ?? 'Event');
    const ts = Number(ev.ts_ms ?? ev.timestamp_ms ?? baseMs + i * 50);
    const dur = Math.max(10, Number(ev.duration_ms ?? 40));
    const low = kindStr.toLowerCase();
    const kind: TimelineSpan['kind'] = low.includes('fail')
      ? 'bad'
      : low.includes('complet') || low.includes('succeed')
        ? 'ok'
        : low.includes('activity')
          ? 'activity'
          : 'workflow';
    return {
      id,
      label: kindStr,
      kind,
      startMs: Math.max(0, ts - baseMs),
      endMs: Math.max(10, ts - baseMs + dur),
      detail: String(ev.detail ?? ev.activity_type ?? ev.task_queue ?? ''),
      raw: ev,
    };
  });
}

export function AppWorkflowDetailPage() {
  const { appId, wfCls, wfId } = useParams({ from: '/apps/$appId/workflows/$wfCls/$wfId' });
  const search = useSearch({ from: '/apps/$appId/workflows/$wfCls/$wfId' });
  const navigate = useNavigate({ from: '/apps/$appId/workflows/$wfCls/$wfId' });
  const qc = useQueryClient();
  const { toast } = useToast();
  const { app } = useResolvedApp(appId);

  const tab = search.tab ?? 'timeline';

  const viewQuery = useQuery({
    queryKey: queryKeys.wfView(wfCls, wfId),
    queryFn: ({ signal }) =>
      apiFetch<DoViewResponse>(
        'GET',
        `/v1/do/_temporal/${encodeURIComponent(wfCls)}/${encodeURIComponent(wfId)}/view`,
        undefined,
        signal,
      ),
    refetchInterval: 4000,
    refetchIntervalInBackground: false,
  });

  const evict = async () => {
    try {
      await apiFetch(
        'POST',
        `/v1/do/_temporal/${encodeURIComponent(wfCls)}/${encodeURIComponent(wfId)}/evict`,
        {},
      );
      toast(`Evicted ${wfCls}/${wfId} to S3`);
      void qc.invalidateQueries();
    } catch (e) {
      toast(e instanceof Error ? e.message : String(e));
    }
  };

  const crumb = useMemo(
    () => (
      <AppCrumb
        app={app}
        appId={appId}
        tail={
          <>
            <Link to="/apps/$appId/workflows" params={{ appId }}>
              Workflows
            </Link>
            <span className="sep">/</span>
            <span>{wfId}</span>
          </>
        }
      />
    ),
    [app, appId, wfId],
  );
  const actions = useMemo(
    () => (
      <>
        <button type="button" className="btn" onClick={() => void viewQuery.refetch()}>
          Refresh
        </button>
        <button type="button" className="btn" onClick={() => void evict()}>
          Evict to S3
        </button>
      </>
    ),
    [wfCls, wfId],
  );
  useTopbar(crumb, actions);

  const parsed = useMemo(() => {
    const body = viewQuery.data?.response?.body;
    if (!body) return null;
    try {
      return JSON.parse(decodeBytesUtf8(body)) as Record<string, unknown>;
    } catch {
      return null;
    }
  }, [viewQuery.data]);

  const timeline = useMemo(() => extractWorkflowTimeline(parsed), [parsed]);
  const maxEnd = Math.max(100, ...timeline.map((s) => s.endMs));
  const selectedStep =
    timeline.find((s) => s.id === search.step) ?? (timeline.length ? timeline[0] : null);

  return (
    <>
      <div className="spark-grid-4">
        <StatCard label="Class" value={wfCls} sub={`LSN ${viewQuery.data?.lsn ?? '—'}`} />
        <StatCard label="Status" value={String(parsed?.status ?? '—')} sub={String(parsed?.workflow_type ?? '')} />
        <StatCard label="Events" value={timeline.length} sub="durable history" />
        <StatCard label="Duration" value={fmtDurationMs(maxEnd)} sub="wall span" />
      </div>

      <div className="tabs">
        {(['timeline', 'history', 'state'] as const).map((t) => (
          <button
            key={t}
            type="button"
            className={`tab${tab === t ? ' active' : ''}`}
            onClick={() => void navigate({ search: (prev) => ({ ...prev, tab: t }), replace: true })}
          >
            {t === 'timeline' ? 'Timeline' : t === 'history' ? `History (${timeline.length})` : 'Raw State'}
          </button>
        ))}
      </div>

      {viewQuery.error ? (
        <EmptyState>
          {viewQuery.error instanceof Error ? viewQuery.error.message : String(viewQuery.error)}
        </EmptyState>
      ) : tab === 'state' || timeline.length === 0 ? (
        <Panel title={`${wfCls} · ${wfId}`} meta={`LSN ${viewQuery.data?.lsn ?? '—'}`}>
          <div className="panel-body">
            <CodeBlock>
              {parsed
                ? JSON.stringify(parsed, null, 2)
                : viewQuery.isLoading
                  ? 'Loading workflow view…'
                  : 'No view payload returned.'}
            </CodeBlock>
          </div>
        </Panel>
      ) : tab === 'history' ? (
        <Panel title="Execution History" meta={`${timeline.length} events`}>
          <div className="table-wrap">
            <table>
              <thead>
                <tr>
                  <th>#</th>
                  <th>Event</th>
                  <th>Offset</th>
                  <th>Detail</th>
                </tr>
              </thead>
              <tbody>
                {[...timeline].reverse().map((s) => (
                  <tr
                    key={s.id}
                    className={`clickable${selectedStep?.id === s.id ? ' selected-row' : ''}`}
                    onClick={() =>
                      void navigate({
                        search: (prev) => ({ ...prev, step: s.id, tab: 'timeline' }),
                        replace: true,
                      })
                    }
                  >
                    <td className="num">{s.id}</td>
                    <td className="mono">
                      <strong>{s.label}</strong>
                    </td>
                    <td className="num">{fmtDurationMs(s.startMs)}</td>
                    <td className="mono mut">{s.detail || '—'}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </Panel>
      ) : (
        <div className="detail-split">
          <Panel title="Execution Timeline" meta="click any bar to deep-link step">
            <div className="gantt-wrap">
              <div className="gantt-axis">
                <span>Step</span>
                <div className="axis-ticks">
                  <span>0ms</span>
                  <span>{fmtDurationMs(maxEnd / 2)}</span>
                  <span>{fmtDurationMs(maxEnd)}</span>
                </div>
                <span style={{ textAlign: 'right' }}>Dur</span>
              </div>
              {timeline.map((s) => {
                const left = (s.startMs / maxEnd) * 100;
                const width = Math.max(2, ((s.endMs - s.startMs) / maxEnd) * 100);
                return (
                  <div
                    key={s.id}
                    className={`g-row${selectedStep?.id === s.id ? ' selected' : ''}`}
                    onClick={() =>
                      void navigate({ search: (prev) => ({ ...prev, step: s.id }), replace: true })
                    }
                  >
                    <div>
                      <div className="g-name">{s.label}</div>
                      <div className="g-sub">#{s.id} {s.detail}</div>
                    </div>
                    <div className="g-track">
                      <div
                        className={`g-bar ${s.kind}`}
                        style={{ left: `${left}%`, width: `${width}%` }}
                      >
                        {s.label}
                      </div>
                    </div>
                    <div className="g-dur">{fmtDurationMs(s.endMs - s.startMs)}</div>
                  </div>
                );
              })}
            </div>
          </Panel>

          <Panel title={`Step Inspector${selectedStep ? ` · #${selectedStep.id}` : ''}`}>
            <div className="panel-body">
              {selectedStep ? (
                <>
                  <div className="kv-row">
                    <span className="kv-k">Event</span>
                    <span className="kv-v">{selectedStep.label}</span>
                  </div>
                  <div className="kv-row">
                    <span className="kv-k">Offset</span>
                    <span className="kv-v">{fmtDurationMs(selectedStep.startMs)}</span>
                  </div>
                  <div className="kv-row">
                    <span className="kv-k">Duration</span>
                    <span className="kv-v">{fmtDurationMs(selectedStep.endMs - selectedStep.startMs)}</span>
                  </div>
                  <div style={{ marginTop: 12 }}>
                    <CodeBlock>{JSON.stringify(selectedStep.raw, null, 2)}</CodeBlock>
                  </div>
                </>
              ) : (
                <div className="mut">Select a timeline step to inspect.</div>
              )}
            </div>
          </Panel>
        </div>
      )}
    </>
  );
}
