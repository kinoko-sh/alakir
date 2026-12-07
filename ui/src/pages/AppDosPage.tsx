import { useMemo, useState } from 'react';
import { Link, useNavigate, useParams, useSearch } from '@tanstack/react-router';
import { useQuery, useQueryClient } from '@tanstack/react-query';
import { apiFetch } from '../api/client';
import type {
  DoForkResponse,
  DoHttpCallResponse,
  DoObjectsPage,
  DoStateResponse,
} from '../api/generated';
import { queryKeys, useDoShards } from '../api/queries';
import { allDoObjects, shortComponentLabel } from '../lib/apps';
import { decodeDoState, setByPath } from '../lib/cbor';
import { decodeBytesUtf8, encodeUtf8Base64, fmtBytes } from '../lib/format';
import { useMetricsHistory } from '../lib/metricsHistory';
import { AppCrumb, useResolvedApp } from '../components/AppCrumb';
import { Badge, CodeBlock, EmptyState, Panel, StatCard, useToast } from '../components/Primitives';
import { useTopbar } from '../components/Shell';

const PER_PAGE = 25;

export function AppDosPage() {
  const { appId } = useParams({ from: '/apps/$appId/dos' });
  const search = useSearch({ from: '/apps/$appId/dos' });
  const navigate = useNavigate({ from: '/apps/$appId/dos' });
  const { app, isLoading } = useResolvedApp(appId);
  const hist = useMetricsHistory();

  const workerFilter = search.worker ?? 'ALL';
  const clsFilter = search.cls ?? 'ALL';
  const stateFilter = search.state ?? 'ALL';
  const q = search.q ?? '';
  const page = search.page ?? 1;
  const offset = (page - 1) * PER_PAGE;

  const workerNames = useMemo(() => {
    if (!app) return [];
    if (workerFilter !== 'ALL' && app.workers.some((w) => w.name === workerFilter)) {
      return [workerFilter];
    }
    if (app.workers.length) return app.workers.map((w) => w.name);
    if (app.internal) return [app.groupName];
    return [];
  }, [app, workerFilter]);

  const objectsQuery = useQuery({
    queryKey: queryKeys.doObjects({
      workers: workerNames,
      cls: clsFilter,
      state: stateFilter,
      q,
      offset,
      limit: PER_PAGE,
    }),
    enabled: workerNames.length > 0,
    queryFn: async ({ signal }) => {
      const buildParams = (wName: string, off: number, lim: number) => {
        const p = new URLSearchParams({ worker: wName, offset: String(off), limit: String(lim) });
        if (clsFilter !== 'ALL') p.set('class', clsFilter);
        if (stateFilter !== 'ALL') {
          p.set('state', stateFilter === 'IDLE' ? 'hibernated' : stateFilter.toLowerCase());
        }
        if (q.trim()) p.set('q', q.trim());
        return p;
      };
      if (workerNames.length === 1) {
        return apiFetch<DoObjectsPage>(
          'GET',
          `/v1/do/objects?${buildParams(workerNames[0], offset, PER_PAGE).toString()}`,
          undefined,
          signal,
        );
      }
      const fetchLim = Math.min(2000, offset + PER_PAGE);
      const results = await Promise.all(
        workerNames.map((w) =>
          apiFetch<DoObjectsPage>(
            'GET',
            `/v1/do/objects?${buildParams(w, 0, fetchLim).toString()}`,
            undefined,
            signal,
          ),
        ),
      );
      return {
        total_all: results.reduce((x, r) => x + r.total_all, 0),
        total: results.reduce((x, r) => x + r.total, 0),
        active_count: results.reduce((x, r) => x + r.active_count, 0),
        hibernated_count: results.reduce((x, r) => x + r.hibernated_count, 0),
        alarms_count: results.reduce((x, r) => x + r.alarms_count, 0),
        classes: [...new Set(results.flatMap((r) => r.classes))].sort(),
        offset,
        limit: PER_PAGE,
        items: results.flatMap((r) => r.items).slice(offset, offset + PER_PAGE),
      } satisfies DoObjectsPage;
    },
    refetchInterval: 4000,
    refetchIntervalInBackground: false,
  });

  const crumb = useMemo(
    () => <AppCrumb app={app} appId={appId} tail="Durable Objects" />,
    [app, appId],
  );
  const actions = useMemo(
    () => (
      <span className="mono mut" style={{ fontSize: 11.5 }}>
        {objectsQuery.data?.total_all ?? app?.dos.length ?? 0} objects
        {app && app.workers.length > 1 ? ` · ${app.workers.length} workers` : ''}
      </span>
    ),
    [objectsQuery.data?.total_all, app],
  );
  useTopbar(crumb, actions);

  if (!app) {
    return <EmptyState>{isLoading ? 'Loading…' : `App "${appId}" not found.`}</EmptyState>;
  }

  const data = objectsQuery.data;
  const classes = data?.classes ?? [...new Set(app.dos.map((o) => o.cls).filter(Boolean))].sort();
  const totalAll = data?.total_all ?? app.dos.length;
  const activeCnt = data?.active_count ?? app.dos.filter((o) => o.owner).length;
  const hibCnt = data?.hibernated_count ?? Math.max(0, totalAll - activeCnt);
  const alarmsCnt = data?.alarms_count ?? app.dos.reduce((x, o) => x + o.alarms_len, 0);
  const total = data?.total ?? totalAll;
  const pages = Math.max(1, Math.ceil(total / PER_PAGE));
  const items = data?.items ?? [];

  return (
    <>
      <div className="spark-grid-4">
        <StatCard
          label="Objects"
          delta={`${classes.length} classes`}
          value={totalAll}
          series={hist.doCount}
          stroke="#6d3eb5"
          sub="single-writer actors"
        />
        <StatCard
          label="Active vs Hibernated"
          delta="S3"
          value={`${activeCnt} / ${totalAll}`}
          sub={`${hibCnt} evicted / idle`}
        />
        <StatCard label="Armed Alarms" delta="durable" deltaTone="ok" value={alarmsCnt} sub="timers, retries & schedules" />
        <StatCard label="Replication" delta="RF=3" deltaTone="ok" value="S3 synced" sub="time-travel & fork enabled" />
      </div>

      <Panel>
        <div className="toolbar">
          <div className="toolbar-left">
            <input
              type="text"
              className="search-input"
              placeholder={`Search ${totalAll} objects by ID…`}
              value={q}
              onChange={(e) => {
                const val = e.target.value;
                void navigate({
                  search: (prev) => ({ ...prev, q: val || undefined, page: 1 }),
                  replace: true,
                });
              }}
            />
            {app.workers.length > 1 && (
              <select
                value={workerFilter}
                onChange={(e) => {
                  const val = e.target.value;
                  void navigate({
                    search: (prev) => ({
                      ...prev,
                      worker: val === 'ALL' ? undefined : val,
                      cls: undefined,
                      page: 1,
                    }),
                    replace: true,
                  });
                }}
              >
                <option value="ALL">All workers ({app.workers.length})</option>
                {app.workers.map((w) => (
                  <option key={w.name} value={w.name}>
                    {shortComponentLabel(w.name, app.groupName, app.envName)}
                  </option>
                ))}
              </select>
            )}
            <select
              value={clsFilter}
              onChange={(e) => {
                const val = e.target.value;
                void navigate({
                  search: (prev) => ({ ...prev, cls: val === 'ALL' ? undefined : val, page: 1 }),
                  replace: true,
                });
              }}
            >
              <option value="ALL">All classes ({classes.length})</option>
              {classes.map((c) => (
                <option key={c} value={c}>
                  {c}
                </option>
              ))}
            </select>
            <div className="filter-pills">
              {(
                [
                  ['ALL', 'All', totalAll],
                  ['ACTIVE', 'Active', activeCnt],
                  ['ALARMS', 'Alarms', alarmsCnt],
                  ['IDLE', 'Hibernated', hibCnt],
                ] as const
              ).map(([key, label, count]) => (
                <button
                  key={key}
                  type="button"
                  className={`fpill${stateFilter === key ? ' active' : ''}`}
                  onClick={() =>
                    void navigate({
                      search: (prev) => ({ ...prev, state: key === 'ALL' ? undefined : key, page: 1 }),
                      replace: true,
                    })
                  }
                >
                  {label}
                  <span className="n">{count}</span>
                </button>
              ))}
            </div>
          </div>
        </div>

        <div className="table-wrap">
          <table>
            <thead>
              <tr>
                <th>Class</th>
                <th>Object ID</th>
                <th>Version</th>
                <th>Alarms</th>
                <th>State</th>
                <th style={{ textAlign: 'right' }}>Inspect</th>
              </tr>
            </thead>
            <tbody>
              {items.length === 0 ? (
                <tr>
                  <td colSpan={6} className="mut">
                    {objectsQuery.isFetching
                      ? 'Loading objects…'
                      : 'No Durable Objects matching filter.'}
                  </td>
                </tr>
              ) : (
                items.map((o) => (
                  <tr
                    key={o.key}
                    className="clickable"
                    onClick={() =>
                      void navigate({
                        to: '/apps/$appId/dos/$worker/$cls/$objectId',
                        params: { appId, worker: o.worker, cls: o.class, objectId: o.id },
                      })
                    }
                  >
                    <td className="mono">
                      {o.class}
                      {app.workers.length > 1 && (
                        <span className="mut" style={{ fontSize: 11 }}>
                          {' '}
                          ({shortComponentLabel(o.worker, app.groupName, app.envName)})
                        </span>
                      )}
                    </td>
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
                        State Explorer →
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
            Showing {items.length} of {total} objects (page {page} / {pages})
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

interface StateRow {
  path: string;
  keyLabel: string;
  depth: number;
  isContainer: boolean;
  typeLabel: string;
  value: unknown;
  byteSize: number;
}

function flattenStateTree(
  val: unknown,
  collapsed: Record<string, boolean>,
  prefix = '',
  depth = 0,
): StateRow[] {
  if (val === null || typeof val !== 'object') return [];
  const entries = Array.isArray(val)
    ? val.map((v, i) => [String(i), v] as const)
    : Object.entries(val as Record<string, unknown>);
  const rows: StateRow[] = [];
  for (const [k, v] of entries) {
    const path = prefix ? `${prefix}.${k}` : k;
    const isContainer = v !== null && typeof v === 'object';
    const typeLabel = Array.isArray(v)
      ? `array[${v.length}]`
      : v === null
        ? 'null'
        : typeof v === 'object'
          ? 'struct'
          : typeof v;
    const byteSize = new TextEncoder().encode(JSON.stringify(v)).length;
    rows.push({
      path,
      keyLabel: Array.isArray(val) ? `[${k}]` : k,
      depth,
      isContainer,
      typeLabel,
      value: v,
      byteSize,
    });
    if (isContainer && !collapsed[path] && depth < 4) {
      rows.push(...flattenStateTree(v, collapsed, path, depth + 1));
    }
  }
  return rows;
}

export function AppDoDetailPage() {
  const { appId, worker, cls, objectId } = useParams({
    from: '/apps/$appId/dos/$worker/$cls/$objectId',
  });
  const search = useSearch({ from: '/apps/$appId/dos/$worker/$cls/$objectId' });
  const navigate = useNavigate({ from: '/apps/$appId/dos/$worker/$cls/$objectId' });
  const qc = useQueryClient();
  const { toast } = useToast();
  const { app } = useResolvedApp(appId);
  const shardsQuery = useDoShards();

  const tab = search.tab ?? 'state';
  const atLsn = search.lsn;

  const [dirty, setDirty] = useState<Record<string, string>>({});
  const [collapsed, setCollapsed] = useState<Record<string, boolean>>({});
  const [forkDstId, setForkDstId] = useState(`${objectId}-fork`);
  const [rpcMethod, setRpcMethod] = useState<'POST' | 'GET'>('POST');
  const [rpcPath, setRpcPath] = useState('/');
  const [rpcBody, setRpcBody] = useState('{}');
  const [rpcOut, setRpcOut] = useState<string | null>(null);

  const stateQuery = useQuery({
    queryKey: queryKeys.doState(worker, cls, objectId, atLsn),
    queryFn: ({ signal }) => {
      const qs = atLsn !== undefined ? `?lsn=${atLsn}` : '';
      return apiFetch<DoStateResponse>(
        'GET',
        `/v1/do/${encodeURIComponent(worker)}/${encodeURIComponent(cls)}/${encodeURIComponent(objectId)}/state${qs}`,
        undefined,
        signal,
      );
    },
  });

  const decoded = useMemo(
    () => decodeDoState(stateQuery.data?.state_b64 ?? ''),
    [stateQuery.data?.state_b64],
  );

  const meta = useMemo(
    () =>
      allDoObjects(shardsQuery.data).find(
        (o) => o.worker === worker && o.cls === cls && o.id === objectId,
      ),
    [shardsQuery.data, worker, cls, objectId],
  );

  const curLsn = stateQuery.data?.lsn;
  const maxLsn = Math.max(curLsn ?? 0, meta?.committed_lsn ?? 0, 1);
  const histLsns = useMemo(() => {
    const out: number[] = [];
    for (let l = maxLsn; l >= Math.max(1, maxLsn - 9); l--) out.push(l);
    return out;
  }, [maxLsn]);

  const computeModifiedState = () => {
    let next = decoded.parsed;
    for (const [p, raw] of Object.entries(dirty)) {
      let val: unknown = raw;
      try {
        val = JSON.parse(raw);
      } catch {
        // treat as string
      }
      next = setByPath(next, p, val);
    }
    return next;
  };

  const commitState = async () => {
    if (!decoded.parsed || decoded.encoding !== 'JSON') {
      return toast('Only JSON-encoded DO states can be edited inline');
    }
    try {
      const next = computeModifiedState();
      const r = await apiFetch<DoStateResponse>(
        'PUT',
        `/v1/do/${encodeURIComponent(worker)}/${encodeURIComponent(cls)}/${encodeURIComponent(objectId)}/state`,
        {
          state_b64: encodeUtf8Base64(JSON.stringify(next)),
          expected_lsn: curLsn ?? null,
        },
      );
      setDirty({});
      toast(`Committed state as LSN ${r.lsn}`);
      void navigate({ search: (prev) => ({ ...prev, lsn: undefined }), replace: true });
      void qc.invalidateQueries();
    } catch (e) {
      toast(`Commit failed: ${e instanceof Error ? e.message : String(e)}`);
    }
  };

  const commitFork = async () => {
    const dst = forkDstId.trim();
    if (!dst) return toast('Enter a destination Object ID');
    try {
      const body: { dst_id: string; lsn?: number; override_state_b64?: string } = {
        dst_id: dst,
        lsn: curLsn,
      };
      if (decoded.parsed && Object.keys(dirty).length > 0) {
        body.override_state_b64 = encodeUtf8Base64(JSON.stringify(computeModifiedState()));
      }
      const r = await apiFetch<DoForkResponse>(
        'POST',
        `/v1/do/${encodeURIComponent(worker)}/${encodeURIComponent(cls)}/${encodeURIComponent(objectId)}/fork`,
        body,
      );
      toast(`Forked to ${dst} (LSN ${r.dst_lsn})`);
      void qc.invalidateQueries();
      void navigate({
        to: '/apps/$appId/dos/$worker/$cls/$objectId',
        params: { appId, worker, cls, objectId: dst },
      });
    } catch (e) {
      toast(`Fork failed: ${e instanceof Error ? e.message : String(e)}`);
    }
  };

  const evictObj = async () => {
    try {
      await apiFetch(
        'POST',
        `/v1/do/${encodeURIComponent(worker)}/${encodeURIComponent(cls)}/${encodeURIComponent(objectId)}/evict`,
        {},
      );
      toast(`Evicted ${cls}/${objectId} to S3`);
      void qc.invalidateQueries();
    } catch (e) {
      toast(e instanceof Error ? e.message : String(e));
    }
  };

  const sendRpc = async () => {
    try {
      const bodyBytes = Array.from(new TextEncoder().encode(rpcBody));
      const r = await apiFetch<DoHttpCallResponse>(
        'POST',
        `/v1/do/${encodeURIComponent(worker)}/${encodeURIComponent(cls)}/${encodeURIComponent(objectId)}/http`,
        {
          request: {
            id: 0,
            method: rpcMethod,
            path: rpcPath,
            query: {},
            headers: { 'content-type': 'application/json' },
            body: bodyBytes,
          },
          timeout_ms: 5000,
        },
      );
      setRpcOut(`HTTP ${r.response.status} (LSN ${r.lsn})\n${decodeBytesUtf8(r.response.body)}`);
      void stateQuery.refetch();
    } catch (e) {
      setRpcOut(`Error: ${e instanceof Error ? e.message : String(e)}`);
    }
  };

  const crumb = useMemo(
    () => (
      <AppCrumb
        app={app}
        appId={appId}
        tail={
          <>
            <Link to="/apps/$appId/dos" params={{ appId }}>
              Durable Objects
            </Link>
            <span className="sep">/</span>
            <span>
              {cls} / {objectId}
            </span>
          </>
        }
      />
    ),
    [app, appId, cls, objectId],
  );
  const actions = useMemo(
    () => (
      <>
        <button
          type="button"
          className="btn"
          onClick={() => void navigate({ search: (prev) => ({ ...prev, tab: 'fork' }), replace: true })}
        >
          Fork &amp; Modify
        </button>
        <button
          type="button"
          className="btn btn-ink"
          disabled={Object.keys(dirty).length === 0}
          onClick={() => void commitState()}
        >
          Commit State
        </button>
      </>
    ),
    [dirty, navigate],
  );
  useTopbar(crumb, actions);

  const dirtyKeys = Object.keys(dirty);
  const rows = useMemo(
    () => flattenStateTree(decoded.parsed, collapsed),
    [decoded.parsed, collapsed],
  );

  return (
    <>
      <div className="spark-grid-4">
        <StatCard
          label="State Size"
          delta={decoded.encoding}
          value={fmtBytes(decoded.rawBytes.length)}
          sub="serialized actor state"
        />
        <StatCard
          label="Version"
          delta="time-travel"
          value={`LSN ${curLsn ?? '—'}`}
          sub={`of ${maxLsn} snapshots · S3 ${meta?.flushed_to_s3_lsn ?? 0}`}
        />
        <StatCard
          label="Armed Alarms"
          delta={meta?.owner ? 'ACTIVE' : 'IDLE'}
          deltaTone={meta?.owner ? 'ok' : undefined}
          value={meta?.alarms_len ?? 0}
          sub={meta?.owner ? `owner node-${meta.owner}` : 'hibernated in S3'}
        />
        <div className="spark-card">
          <div className="spark-top">
            <span className="spark-lbl">Actions</span>
          </div>
          <div style={{ display: 'flex', gap: 6, marginTop: 8, flexWrap: 'wrap' }}>
            <button type="button" className="btn btn-xs" onClick={() => void evictObj()}>
              Evict to S3
            </button>
            <button
              type="button"
              className="btn btn-xs"
              onClick={() => {
                void navigate({ search: (prev) => ({ ...prev, lsn: undefined }), replace: true });
                void stateQuery.refetch();
              }}
            >
              Reload Latest
            </button>
          </div>
        </div>
      </div>

      <div className="tabs">
        {(
          [
            ['state', 'State Explorer'],
            ['http', 'HTTP RPC'],
            ['fork', 'Fork & Modify'],
          ] as const
        ).map(([t, lbl]) => (
          <button
            key={t}
            type="button"
            className={`tab${tab === t ? ' active' : ''}`}
            onClick={() => void navigate({ search: (prev) => ({ ...prev, tab: t }), replace: true })}
          >
            {lbl}
          </button>
        ))}
      </div>

      <div className="detail-split">
        {tab === 'http' ? (
          <Panel title="Send HTTP Request to Object" meta="live actor RPC">
            <div className="panel-body">
              <div style={{ display: 'flex', gap: 6, marginBottom: 8 }}>
                <select
                  style={{ width: 88 }}
                  value={rpcMethod}
                  onChange={(e) => setRpcMethod(e.target.value as 'POST' | 'GET')}
                >
                  <option value="POST">POST</option>
                  <option value="GET">GET</option>
                </select>
                <input
                  type="text"
                  style={{ flex: 1 }}
                  value={rpcPath}
                  onChange={(e) => setRpcPath(e.target.value)}
                />
                <button type="button" className="btn btn-sm btn-ink" onClick={() => void sendRpc()}>
                  Send
                </button>
              </div>
              <textarea
                style={{ width: '100%', minHeight: 88 }}
                value={rpcBody}
                onChange={(e) => setRpcBody(e.target.value)}
              />
              {rpcOut && (
                <div style={{ marginTop: 10 }}>
                  <CodeBlock>{rpcOut}</CodeBlock>
                </div>
              )}
            </div>
          </Panel>
        ) : tab === 'fork' ? (
          <Panel title="Fork & Modify Object" meta={`Clone at LSN ${curLsn ?? maxLsn}`}>
            <div className="panel-body">
              <div className="field">
                <label htmlFor="fork-dst">Destination Object ID</label>
                <input
                  id="fork-dst"
                  type="text"
                  value={forkDstId}
                  onChange={(e) => setForkDstId(e.target.value)}
                />
              </div>
              <div className="mut mono" style={{ fontSize: 11.5, marginTop: 8 }}>
                {dirtyKeys.length > 0
                  ? `Will apply ${dirtyKeys.length} pending state edit(s) to the fork.`
                  : 'Clones exact state snapshot into a new isolated Durable Object.'}
              </div>
              <div style={{ marginTop: 12 }}>
                <button type="button" className="btn btn-ink" onClick={() => void commitFork()}>
                  Create Fork
                </button>
              </div>
            </div>
          </Panel>
        ) : (
          <Panel title={`State Explorer · ${cls} / ${objectId}`} meta={`LSN ${curLsn ?? '—'}`}>
            <div className="table-wrap">
              <table>
                <thead>
                  <tr>
                    <th>Field</th>
                    <th>Type</th>
                    <th>Value</th>
                    <th>Size</th>
                    <th style={{ textAlign: 'right' }}>Edit</th>
                  </tr>
                </thead>
                <tbody>
                  {stateQuery.isLoading ? (
                    <tr>
                      <td colSpan={5} className="mut mono">
                        Loading state…
                      </td>
                    </tr>
                  ) : rows.length === 0 ? (
                    <tr>
                      <td colSpan={5}>
                        <div className="mut" style={{ marginBottom: 6 }}>
                          Raw / empty state ({fmtBytes(decoded.rawBytes.length)})
                        </div>
                        {decoded.rawBytes.length > 0 && (
                          <CodeBlock>
                            {new TextDecoder().decode(decoded.rawBytes).slice(0, 1200)}
                          </CodeBlock>
                        )}
                      </td>
                    </tr>
                  ) : (
                    rows.map((r) => {
                      const isDirty = Object.prototype.hasOwnProperty.call(dirty, r.path);
                      const isSelected = search.path === r.path;
                      return (
                        <tr
                          key={r.path}
                          className={`${isDirty ? 'modified-row' : ''}${isSelected ? ' selected-row' : ''}`}
                          onClick={() =>
                            void navigate({
                              search: (prev) => ({ ...prev, path: r.path }),
                              replace: true,
                            })
                          }
                        >
                          <td>
                            <div
                              className="mono"
                              style={{
                                paddingLeft: r.depth * 18,
                                display: 'flex',
                                alignItems: 'center',
                                gap: 6,
                                fontWeight: 600,
                                fontSize: 12.5,
                              }}
                            >
                              {r.isContainer && (
                                <button
                                  type="button"
                                  className="btn btn-xs"
                                  style={{ padding: '0 4px', lineHeight: '14px' }}
                                  onClick={(e) => {
                                    e.stopPropagation();
                                    setCollapsed((prev) => ({ ...prev, [r.path]: !prev[r.path] }));
                                  }}
                                >
                                  {collapsed[r.path] ? '+' : '−'}
                                </button>
                              )}
                              <span>{r.keyLabel}</span>
                              {isDirty && <Badge tone="warn">EDITED</Badge>}
                            </div>
                          </td>
                          <td>
                            <Badge tone="type">{r.typeLabel}</Badge>
                          </td>
                          <td>
                            {r.isContainer ? (
                              <span className="mut mono">
                                {Array.isArray(r.value)
                                  ? `${r.value.length} items`
                                  : `{ ${Object.keys(r.value as Record<string, unknown>).length} fields }`}
                              </span>
                            ) : isDirty ? (
                              <input
                                className="inline-edit"
                                value={dirty[r.path]}
                                onClick={(e) => e.stopPropagation()}
                                onChange={(e) =>
                                  setDirty((prev) => ({ ...prev, [r.path]: e.target.value }))
                                }
                              />
                            ) : (
                              <span className="mono">{JSON.stringify(r.value)}</span>
                            )}
                          </td>
                          <td className="num mut">{fmtBytes(r.byteSize)}</td>
                          <td style={{ textAlign: 'right' }} onClick={(e) => e.stopPropagation()}>
                            {!r.isContainer &&
                              (isDirty ? (
                                <button
                                  type="button"
                                  className="btn btn-xs"
                                  onClick={() =>
                                    setDirty((prev) => {
                                      const next = { ...prev };
                                      delete next[r.path];
                                      return next;
                                    })
                                  }
                                >
                                  Reset
                                </button>
                              ) : (
                                <button
                                  type="button"
                                  className="btn btn-xs"
                                  onClick={() =>
                                    setDirty((prev) => ({
                                      ...prev,
                                      [r.path]: JSON.stringify(r.value),
                                    }))
                                  }
                                >
                                  Edit
                                </button>
                              ))}
                          </td>
                        </tr>
                      );
                    })
                  )}
                </tbody>
              </table>
            </div>
            <div className="pager">
              <span style={{ color: dirtyKeys.length ? 'var(--warn)' : 'var(--mut)' }}>
                {dirtyKeys.length
                  ? `${dirtyKeys.length} unsaved edit(s): ${dirtyKeys.join(', ')}`
                  : `LSN ${curLsn ?? '—'} · shard-${meta?.shard_id ?? '?'}`}
              </span>
              {dirtyKeys.length > 0 && (
                <div style={{ display: 'flex', gap: 6 }}>
                  <button type="button" className="btn btn-xs" onClick={() => setDirty({})}>
                    Discard
                  </button>
                  <button
                    type="button"
                    className="btn btn-xs btn-ink"
                    onClick={() => void commitState()}
                  >
                    Commit as LSN {(curLsn ?? 0) + 1}
                  </button>
                </div>
              )}
            </div>
          </Panel>
        )}

        <Panel title="History (Time-Travel)" meta="click LSN to deep-link">
          {histLsns.map((l) => {
            const active = (atLsn ?? curLsn) === l;
            return (
              <div
                key={l}
                style={{
                  padding: '9px 14px',
                  borderBottom: '1px solid var(--rule-2)',
                  cursor: 'pointer',
                  display: 'flex',
                  justifyContent: 'space-between',
                  backgroundColor: active ? 'var(--paper)' : undefined,
                  backgroundImage: active ? 'var(--dither-stone-sel)' : undefined,
                  borderLeft: active ? '2px solid var(--ink)' : '2px solid transparent',
                }}
                onClick={() => {
                  setDirty({});
                  void navigate({
                    search: (prev) => ({ ...prev, lsn: l === maxLsn ? undefined : l }),
                    replace: true,
                  });
                }}
              >
                <span className="mono" style={{ fontWeight: 700, fontSize: 12 }}>
                  LSN {l}{' '}
                  {l === maxLsn && <Badge tone="ok">LATEST</Badge>}
                </span>
                <span className="mono mut" style={{ fontSize: 11 }}>
                  {l <= (meta?.flushed_to_s3_lsn ?? 0) ? 'S3' : 'WAL'}
                </span>
              </div>
            );
          })}
        </Panel>
      </div>
    </>
  );
}
