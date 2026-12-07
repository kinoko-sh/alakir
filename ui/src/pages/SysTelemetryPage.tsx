import { useCallback, useMemo, useState } from 'react';
import { Link, useNavigate, useParams, useSearch } from '@tanstack/react-router';
import { useQuery } from '@tanstack/react-query';
import { apiFetch, useSse } from '../api/client';
import type {
  TelemetryLog,
  TelemetryLogsResponse,
  TelemetrySpan,
  TelemetryTracesResponse,
  TraceDetailResponse,
} from '../api/generated';
import { queryKeys } from '../api/queries';
import { fmtDurationMs, fmtTsNs } from '../lib/format';
import { Badge, CodeBlock, EmptyState, Panel, StatCard } from '../components/Primitives';
import { useTopbar } from '../components/Shell';

const MAX_LIVE_LOGS = 500;

export function appendLogRing(
  prev: readonly TelemetryLog[],
  incoming: TelemetryLog,
  max = MAX_LIVE_LOGS,
): TelemetryLog[] {
  const next = [incoming, ...prev];
  return next.length > max ? next.slice(0, max) : next;
}

export interface SpanTreeRow {
  span: TelemetrySpan;
  depth: number;
}

export function buildSpanTree(spans: readonly TelemetrySpan[]): SpanTreeRow[] {
  const byId = new Map(spans.map((s) => [s.span_id, s]));
  const children = new Map<string, TelemetrySpan[]>();
  const roots: TelemetrySpan[] = [];
  for (const s of spans) {
    if (s.parent_span_id && byId.has(s.parent_span_id)) {
      const list = children.get(s.parent_span_id) ?? [];
      list.push(s);
      children.set(s.parent_span_id, list);
    } else {
      roots.push(s);
    }
  }
  const sortStart = (a: TelemetrySpan, b: TelemetrySpan) => a.start_ns - b.start_ns;
  roots.sort(sortStart);
  for (const list of children.values()) list.sort(sortStart);

  const out: SpanTreeRow[] = [];
  const visit = (s: TelemetrySpan, depth: number) => {
    out.push({ span: s, depth });
    for (const c of children.get(s.span_id) ?? []) visit(c, depth + 1);
  };
  for (const r of roots) visit(r, 0);
  return out;
}

function spanKindClass(span: TelemetrySpan): string {
  if (span.status === 'error' || span.error) return 'k-err';
  const k = span.kind.toLowerCase();
  if (k.includes('http') || k.includes('ingress')) return 'k-http';
  if (k.includes('worker')) return 'k-worker';
  if (k.includes('do')) return 'k-do';
  if (k.includes('db') || k.includes('pg') || k.includes('neon')) return 'k-db';
  if (k.includes('stream')) return 'k-stream';
  if (k.includes('sock')) return 'k-sock';
  return 'k-otlp';
}

export function SysTelemetryPage() {
  const search = useSearch({ from: '/system/telemetry' });
  const navigate = useNavigate({ from: '/system/telemetry' });

  const tab = search.tab ?? 'logs';
  const service = search.service ?? '';
  const level = search.level ?? '';
  const q = search.q ?? '';
  const live = !!search.live;

  const [liveLogs, setLiveLogs] = useState<TelemetryLog[]>([]);

  const logsParams = useMemo(() => {
    const p: Record<string, string> = { limit: '200' };
    if (service) p.service = service;
    if (level) p.level = level;
    if (q) p.q = q;
    return p;
  }, [service, level, q]);

  const logsQuery = useQuery({
    queryKey: queryKeys.telemetryLogs(logsParams),
    enabled: tab === 'logs',
    queryFn: ({ signal }) => {
      const qs = new URLSearchParams(logsParams);
      return apiFetch<TelemetryLogsResponse>(
        'GET',
        `/v1/telemetry/logs?${qs.toString()}`,
        undefined,
        signal,
      );
    },
    refetchInterval: live ? false : 5000,
    refetchIntervalInBackground: false,
  });

  const tracesQuery = useQuery({
    queryKey: queryKeys.telemetryTraces(logsParams),
    enabled: tab === 'traces',
    queryFn: ({ signal }) => {
      const qs = new URLSearchParams(logsParams);
      return apiFetch<TelemetryTracesResponse>(
        'GET',
        `/v1/telemetry/traces?${qs.toString()}`,
        undefined,
        signal,
      );
    },
    refetchInterval: 5000,
    refetchIntervalInBackground: false,
  });

  const sseUrl = useMemo(() => {
    const qs = new URLSearchParams();
    if (service) qs.set('service', service);
    if (level) qs.set('level', level);
    if (q) qs.set('q', q);
    const s = qs.toString();
    return s ? `/v1/telemetry/stream?${s}` : '/v1/telemetry/stream';
  }, [service, level, q]);

  const onSseLog = useCallback((item: TelemetryLog) => {
    setLiveLogs((prev) => appendLogRing(prev, item));
  }, []);

  const sse = useSse<TelemetryLog>({
    url: sseUrl,
    enabled: live && tab === 'logs',
    onMessage: onSseLog,
  });

  const actions = useMemo(
    () => (
      <>
        <button
          type="button"
          className="btn"
          onClick={() => void (tab === 'logs' ? logsQuery.refetch() : tracesQuery.refetch())}
        >
          Refresh
        </button>
        {tab === 'logs' && (
          <button
            type="button"
            className={`btn${live ? ' btn-ink' : ''}`}
            onClick={() => {
              if (!live) setLiveLogs([]);
              void navigate({
                search: (prev) => ({ ...prev, live: live ? undefined : true }),
                replace: true,
              });
            }}
          >
            {live ? `● Live SSE (${sse.status})` : 'Live Tail'}
          </button>
        )}
      </>
    ),
    [live, logsQuery, navigate, sse.status, tab, tracesQuery],
  );
  useTopbar(
    <>
      <span className="mut" style={{ fontWeight: 500 }}>
        System
      </span>
      <span className="sep">/</span>
      <span>Logs &amp; Traces</span>
    </>,
    actions,
  );

  const displayedLogs = useMemo(() => {
    const base = logsQuery.data?.logs ?? [];
    const combined = live ? [...liveLogs, ...base] : [...base];
    return combined.sort((a, b) => b.ts_ns - a.ts_ns).slice(0, MAX_LIVE_LOGS);
  }, [live, liveLogs, logsQuery.data?.logs]);

  const traces = useMemo(
    () => [...(tracesQuery.data?.traces ?? [])].sort((a, b) => b.start_ns - a.start_ns),
    [tracesQuery.data?.traces],
  );
  const selectedLog = search.logId
    ? displayedLogs.find((l) => `${l.ts_ns}-${l.node_id}` === search.logId)
    : null;

  return (
    <>
      <div className="tabs">
        <button
          type="button"
          className={`tab${tab === 'logs' ? ' active' : ''}`}
          onClick={() => void navigate({ search: (prev) => ({ ...prev, tab: 'logs' }), replace: true })}
        >
          Logs {live && <span className="tel-pulse" style={{ marginLeft: 6 }} />}
        </button>
        <button
          type="button"
          className={`tab${tab === 'traces' ? ' active' : ''}`}
          onClick={() =>
            void navigate({
              search: (prev) => ({ ...prev, tab: 'traces', live: undefined }),
              replace: true,
            })
          }
        >
          Traces <span className="cnt">{traces.length}</span>
        </button>
      </div>

      <Panel>
        <div className="toolbar">
          <div className="toolbar-left">
            <input
              type="text"
              className="search-input"
              placeholder="Search body / trace ID…"
              value={q}
              onChange={(e) => {
                const val = e.target.value;
                void navigate({ search: (prev) => ({ ...prev, q: val || undefined }), replace: true });
              }}
            />
            <input
              type="text"
              style={{ width: 160 }}
              placeholder="Service filter…"
              value={service}
              onChange={(e) => {
                const val = e.target.value;
                void navigate({
                  search: (prev) => ({ ...prev, service: val || undefined }),
                  replace: true,
                });
              }}
            />
            <select
              value={level}
              onChange={(e) => {
                const val = e.target.value;
                void navigate({
                  search: (prev) => ({ ...prev, level: val || undefined }),
                  replace: true,
                });
              }}
            >
              <option value="">All levels</option>
              <option value="error">ERROR</option>
              <option value="warn">WARN</option>
              <option value="info">INFO</option>
              <option value="debug">DEBUG</option>
            </select>
          </div>
          <div className="toolbar-right">
            <Link
              to="/system/streams/$streamName"
              params={{ streamName: '_telemetry' }}
              className="btn btn-xs"
            >
              Inspect _telemetry Stream →
            </Link>
          </div>
        </div>

        {tab === 'traces' ? (
          <div className="table-wrap">
            <table>
              <thead>
                <tr>
                  <th>Trace</th>
                  <th>Root Span</th>
                  <th>Services</th>
                  <th>Spans</th>
                  <th className="num">Duration</th>
                  <th>Status</th>
                </tr>
              </thead>
              <tbody>
                {traces.length === 0 ? (
                  <tr>
                    <td colSpan={6} className="mut">
                      {tracesQuery.isFetching ? 'Loading traces…' : 'No traces recorded yet.'}
                    </td>
                  </tr>
                ) : (
                  traces.map((t) => (
                    <tr
                      key={t.trace_id}
                      className="clickable"
                      onClick={() =>
                        void navigate({
                          to: '/system/telemetry/traces/$traceId',
                          params: { traceId: t.trace_id },
                        })
                      }
                    >
                      <td className="mono">{t.trace_id.slice(0, 12)}</td>
                      <td className="mono">
                        <strong>{t.root_name}</strong>{' '}
                        <span className="mut">({t.root_service})</span>
                      </td>
                      <td className="mono mut">{t.services.join(', ')}</td>
                      <td className="num">{t.span_count}</td>
                      <td className="num">{fmtDurationMs(t.duration_ms)}</td>
                      <td>
                        <Badge tone={t.has_error ? 'bad' : 'ok'}>
                          {t.has_error ? 'ERROR' : 'OK'}
                        </Badge>
                      </td>
                    </tr>
                  ))
                )}
              </tbody>
            </table>
          </div>
        ) : (
          <div className="table-wrap">
            <table>
              <thead>
                <tr>
                  <th>Time</th>
                  <th>Level</th>
                  <th>Service</th>
                  <th>Trace</th>
                  <th>Message</th>
                </tr>
              </thead>
              <tbody>
                {displayedLogs.length === 0 ? (
                  <tr>
                    <td colSpan={5} className="mut">
                      {logsQuery.isFetching ? 'Loading logs…' : 'No telemetry logs match filter.'}
                    </td>
                  </tr>
                ) : (
                  displayedLogs.map((l, idx) => {
                    const id = `${l.ts_ns}-${l.node_id}`;
                    const lvlLow = l.level.toLowerCase();
                    const tone =
                      lvlLow === 'error' ? 'bad' : lvlLow === 'warn' ? 'warn' : 'mut';
                    return (
                      <tr
                        key={`${id}-${idx}`}
                        className={`clickable${search.logId === id ? ' selected-row' : ''}`}
                        onClick={() =>
                          void navigate({
                            search: (prev) => ({ ...prev, logId: search.logId === id ? undefined : id }),
                            replace: true,
                          })
                        }
                      >
                        <td className="mono mut" style={{ whiteSpace: 'nowrap' }}>
                          {fmtTsNs(l.ts_ns)}
                        </td>
                        <td>
                          <Badge tone={tone}>{l.level.toUpperCase()}</Badge>
                        </td>
                        <td className="mono">{l.service}</td>
                        <td className="mono" onClick={(e) => e.stopPropagation()}>
                          {l.trace_id ? (
                            <Link
                              to="/system/telemetry/traces/$traceId"
                              params={{ traceId: l.trace_id }}
                              search={{ span: l.span_id ?? undefined }}
                              style={{ color: 'var(--accent)' }}
                            >
                              {l.trace_id.slice(0, 10)}
                            </Link>
                          ) : (
                            <span className="mut">—</span>
                          )}
                        </td>
                        <td className="mono" style={{ fontSize: 11.5 }}>
                          {l.body}
                        </td>
                      </tr>
                    );
                  })
                )}
              </tbody>
            </table>
          </div>
        )}
      </Panel>

      {selectedLog && (
        <Panel
          title={`Log Detail · ${selectedLog.service}`}
          meta={`node-${selectedLog.node_id} · ${selectedLog.source}`}
          actions={
            <button
              type="button"
              className="btn btn-xs"
              onClick={() =>
                void navigate({ search: (prev) => ({ ...prev, logId: undefined }), replace: true })
              }
            >
              Close
            </button>
          }
        >
          <div className="panel-body">
            <CodeBlock>{JSON.stringify(selectedLog, null, 2)}</CodeBlock>
          </div>
        </Panel>
      )}
    </>
  );
}

export function SysTelemetryTracePage() {
  const { traceId } = useParams({ from: '/system/telemetry/traces/$traceId' });
  const search = useSearch({ from: '/system/telemetry/traces/$traceId' });
  const navigate = useNavigate({ from: '/system/telemetry/traces/$traceId' });

  const traceQuery = useQuery({
    queryKey: queryKeys.telemetryTrace(traceId),
    queryFn: ({ signal }) =>
      apiFetch<TraceDetailResponse>(
        'GET',
        `/v1/telemetry/traces/${encodeURIComponent(traceId)}`,
        undefined,
        signal,
      ),
  });

  useTopbar(
    <>
      <span className="mut" style={{ fontWeight: 500 }}>
        System
      </span>
      <span className="sep">/</span>
      <Link to="/system/telemetry" search={{ tab: 'traces' }}>
        Logs &amp; Traces
      </Link>
      <span className="sep">/</span>
      <span className="mono">{traceId}</span>
    </>,
    <button type="button" className="btn" onClick={() => void traceQuery.refetch()}>
      Refresh
    </button>,
  );

  const trace = traceQuery.data;
  const rows = useMemo(() => (trace ? buildSpanTree(trace.spans) : []), [trace]);

  if (!trace) {
    return (
      <EmptyState>
        {traceQuery.isLoading ? 'Loading trace waterfall…' : `Trace ${traceId} not found.`}
      </EmptyState>
    );
  }

  const totalNs = Math.max(1, trace.end_ns - trace.start_ns);
  const selectedSpan =
    trace.spans.find((s) => s.span_id === search.span) ?? rows[0]?.span ?? null;

  return (
    <>
      <div className="spark-grid-4">
        <StatCard label="Trace ID" value={traceId.slice(0, 14)} sub={traceId} />
        <StatCard label="Duration" value={fmtDurationMs(trace.duration_ms)} sub="end-to-end" />
        <StatCard label="Spans" value={trace.spans.length} sub="distributed spans" />
        <StatCard label="Correlated Logs" value={trace.logs.length} sub="attached to spans" />
      </div>

      <div className="tel-split">
        <Panel title="Execution Waterfall" meta="click any span to deep-link">
          <div className="tel-wf-axis">
            <span>Span / Service</span>
            <div className="axis-ticks">
              <span>0ms</span>
              <span>{fmtDurationMs(trace.duration_ms / 2)}</span>
              <span>{fmtDurationMs(trace.duration_ms)}</span>
            </div>
            <span style={{ textAlign: 'right' }}>Dur</span>
          </div>
          {rows.map(({ span, depth }) => {
            const leftPct = ((span.start_ns - trace.start_ns) / totalNs) * 100;
            const widthPct = Math.max(1.5, ((span.end_ns - span.start_ns) / totalNs) * 100);
            const durMs = (span.end_ns - span.start_ns) / 1e6;
            const isSel = selectedSpan?.span_id === span.span_id;
            const isErr = span.status === 'error' || !!span.error;
            return (
              <div
                key={span.span_id}
                className={`tel-wf-row${isSel ? ' selected' : ''}${isErr ? ' is-err' : ''}`}
                onClick={() =>
                  void navigate({ search: { span: span.span_id }, replace: true })
                }
              >
                <div className="tel-wf-grid">
                  <div style={{ paddingLeft: depth * 14, overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap' }}>
                    <span className="mono" style={{ fontSize: 11.5, fontWeight: 600 }}>
                      {span.name}
                    </span>{' '}
                    <span className="mut mono" style={{ fontSize: 10.5 }}>
                      {span.service}
                    </span>
                  </div>
                  <div className="tel-wf-track">
                    <div
                      className={`tel-wf-bar ${spanKindClass(span)}`}
                      style={{ left: `${leftPct}%`, width: `${widthPct}%` }}
                    >
                      {span.kind}
                    </div>
                  </div>
                  <div className="g-dur">{fmtDurationMs(durMs)}</div>
                </div>
              </div>
            );
          })}
        </Panel>

        <Panel title={selectedSpan ? `Span · ${selectedSpan.name}` : 'Span Inspector'}>
          <div className="panel-body">
            {selectedSpan ? (
              <>
                <div className="kv-row">
                  <span className="kv-k">Span ID</span>
                  <span className="kv-v">{selectedSpan.span_id}</span>
                </div>
                <div className="kv-row">
                  <span className="kv-k">Service</span>
                  <span className="kv-v">{selectedSpan.service}</span>
                </div>
                <div className="kv-row">
                  <span className="kv-k">Node</span>
                  <span className="kv-v">node-{selectedSpan.node_id}</span>
                </div>
                <div className="kv-row">
                  <span className="kv-k">Kind / Status</span>
                  <span className="kv-v">
                    {selectedSpan.kind} · {selectedSpan.status}
                  </span>
                </div>
                {selectedSpan.error && (
                  <div style={{ marginTop: 10 }}>
                    <CodeBlock>{selectedSpan.error}</CodeBlock>
                  </div>
                )}
                <div style={{ marginTop: 10 }}>
                  <CodeBlock>{JSON.stringify(selectedSpan.attrs ?? {}, null, 2)}</CodeBlock>
                </div>
              </>
            ) : (
              <div className="mut">Select a span to inspect attributes.</div>
            )}
          </div>
        </Panel>
      </div>
    </>
  );
}
