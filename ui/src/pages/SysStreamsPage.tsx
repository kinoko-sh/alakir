import { useCallback, useMemo, useState } from 'react';
import { Link, useNavigate, useParams, useSearch } from '@tanstack/react-router';
import { useQuery } from '@tanstack/react-query';
import { apiFetch, useSse } from '../api/client';
import type { StreamReadResponse, StreamRecordJson, StreamSpec } from '../api/generated';
import { queryKeys, useStreamsList } from '../api/queries';
import { fmtDurationMs, fmtTsNs } from '../lib/format';
import { Badge, EmptyState, Panel, StatCard } from '../components/Primitives';
import { useTopbar } from '../components/Shell';

const TELEMETRY_SPEC: StreamSpec = {
  name: '_telemetry',
  mode: 'local',
  partitions: 1,
  retention_ms: 7 * 24 * 60 * 60 * 1000,
};

export function SysStreamsPage() {
  const search = useSearch({ from: '/system/streams' });
  const navigate = useNavigate({ from: '/system/streams' });
  const streamsQuery = useStreamsList();

  useTopbar(
    <>
      <span className="mut" style={{ fontWeight: 500 }}>
        System
      </span>
      <span className="sep">/</span>
      <span>Streams</span>
    </>,
    <button type="button" className="btn" onClick={() => void streamsQuery.refetch()}>
      Refresh
    </button>,
  );

  const allStreams = useMemo(() => {
    const declared = streamsQuery.data?.streams ?? [];
    const hasTel = declared.some((s) => s.name === '_telemetry');
    return hasTel ? declared : [TELEMETRY_SPEC, ...declared];
  }, [streamsQuery.data]);

  const q = (search.q ?? '').trim().toLowerCase();
  const filtered = allStreams.filter((s) => !q || s.name.toLowerCase().includes(q));

  return (
    <Panel title="Declared Streams" meta="click any stream to inspect partitions, records & live SSE">
      <div className="toolbar">
        <div className="toolbar-left">
          <input
            type="text"
            className="search-input"
            placeholder="Filter streams…"
            value={search.q ?? ''}
            onChange={(e) => {
              const val = e.target.value;
              void navigate({ search: { q: val || undefined }, replace: true });
            }}
          />
        </div>
      </div>
      <div className="table-wrap">
        <table>
          <thead>
            <tr>
              <th>Stream</th>
              <th>Mode</th>
              <th>Partitions</th>
              <th>Retention</th>
              <th style={{ textAlign: 'right' }}>Inspect</th>
            </tr>
          </thead>
          <tbody>
            {filtered.length === 0 ? (
              <tr>
                <td colSpan={5} className="mut">
                  No streams matching filter.
                </td>
              </tr>
            ) : (
              filtered.map((s) => (
                <tr
                  key={s.name}
                  className="clickable"
                  onClick={() =>
                    void navigate({
                      to: '/system/streams/$streamName',
                      params: { streamName: s.name },
                    })
                  }
                >
                  <td className="mono">
                    <strong>{s.name}</strong>
                  </td>
                  <td>
                    <Badge tone={s.mode === 'durable' ? 'ok' : 'warn'}>
                      {(s.mode ?? 'durable').toUpperCase()}
                    </Badge>
                  </td>
                  <td className="num">{s.partitions ?? 1}</td>
                  <td className="mono mut">{fmtDurationMs(s.retention_ms ?? 0)}</td>
                  <td style={{ textAlign: 'right' }}>
                    <span className="mono" style={{ color: 'var(--accent)', fontSize: 12 }}>
                      Records →
                    </span>
                  </td>
                </tr>
              ))
            )}
          </tbody>
        </table>
      </div>
    </Panel>
  );
}

export function SysStreamDetailPage() {
  const { streamName } = useParams({ from: '/system/streams/$streamName' });
  const search = useSearch({ from: '/system/streams/$streamName' });
  const navigate = useNavigate({ from: '/system/streams/$streamName' });

  const partition = search.partition ?? 0;
  const offset = search.offset;
  const keyFilter = search.key ?? '';
  const live = !!search.live;

  const [liveRecords, setLiveRecords] = useState<StreamRecordJson[]>([]);

  const readParams = useMemo(() => {
    const p: Record<string, string> = { partition: String(partition), limit: '100' };
    if (offset !== undefined) p.offset = String(offset);
    if (keyFilter) p.key = keyFilter;
    return p;
  }, [partition, offset, keyFilter]);

  const readQuery = useQuery({
    queryKey: queryKeys.streamRead(streamName, readParams),
    queryFn: ({ signal }) => {
      const qs = new URLSearchParams(readParams);
      return apiFetch<StreamReadResponse>(
        'GET',
        `/v1/streams/${encodeURIComponent(streamName)}/read?${qs.toString()}`,
        undefined,
        signal,
      );
    },
    refetchInterval: live ? false : 4000,
    refetchIntervalInBackground: false,
  });

  const tailUrl = useMemo(() => {
    const qs = new URLSearchParams({ partition: String(partition) });
    if (offset !== undefined) qs.set('offset', String(offset));
    if (keyFilter) qs.set('key', keyFilter);
    return `/v1/streams/${encodeURIComponent(streamName)}/tail?${qs.toString()}`;
  }, [streamName, partition, offset, keyFilter]);

  const onRecord = useCallback((rec: StreamRecordJson) => {
    setLiveRecords((prev) => [rec, ...prev].slice(0, 300));
  }, []);

  const sse = useSse<StreamRecordJson>({
    url: tailUrl,
    enabled: live,
    onMessage: onRecord,
  });

  const actions = useMemo(
    () => (
      <>
        <button type="button" className="btn" onClick={() => void readQuery.refetch()}>
          Refresh
        </button>
        <button
          type="button"
          className={`btn${live ? ' btn-ink' : ''}`}
          onClick={() => {
            if (!live) setLiveRecords([]);
            void navigate({
              search: (prev) => ({ ...prev, live: live ? undefined : true }),
              replace: true,
            });
          }}
        >
          {live ? `● Live SSE (${sse.status})` : 'Live Tail'}
        </button>
      </>
    ),
    [live, navigate, readQuery, sse.status],
  );
  useTopbar(
    <>
      <span className="mut" style={{ fontWeight: 500 }}>
        System
      </span>
      <span className="sep">/</span>
      <Link to="/system/streams">Streams</Link>
      <span className="sep">/</span>
      <span className="mono">{streamName}</span>
    </>,
    actions,
  );

  const data = readQuery.data;
  const records = useMemo(() => {
    const merged = live ? [...liveRecords, ...(data?.records ?? [])] : [...(data?.records ?? [])];
    const byOffset = new Map<number, (typeof merged)[number]>();
    for (const r of merged) byOffset.set(r.offset, r);
    return [...byOffset.values()]
      .sort((a, b) => b.offset - a.offset || b.ts_ns - a.ts_ns)
      .slice(0, 300);
  }, [data?.records, live, liveRecords]);
  const groups = Object.entries(data?.groups ?? {});

  return (
    <>
      <div className="spark-grid-4">
        <StatCard label="Stream" value={streamName} sub={data?.mode ?? '—'} />
        <StatCard label="Partition" value={`p${partition}`} sub="key-hashed" />
        <StatCard label="Next Offset" value={data?.next_offset ?? '—'} sub={`${records.length} shown`} />
        <StatCard label="Consumer Groups" value={groups.length} sub="manifest cursors" />
      </div>

      {readQuery.error && (
        <EmptyState>
          {readQuery.error instanceof Error ? readQuery.error.message : String(readQuery.error)}
        </EmptyState>
      )}

      <Panel>
        <div className="toolbar">
          <div className="toolbar-left">
            <label className="mono mut" style={{ fontSize: 11.5 }}>
              Partition:
              <input
                type="number"
                min={0}
                style={{ width: 70, marginLeft: 6 }}
                value={partition}
                onChange={(e) =>
                  void navigate({
                    search: (prev) => ({ ...prev, partition: Math.max(0, Number(e.target.value) || 0) }),
                    replace: true,
                  })
                }
              />
            </label>
            <label className="mono mut" style={{ fontSize: 11.5 }}>
              Offset:
              <input
                type="text"
                style={{ width: 95, marginLeft: 6 }}
                placeholder="latest"
                value={offset ?? ''}
                onChange={(e) => {
                  const v = e.target.value.trim();
                  void navigate({
                    search: (prev) => ({
                      ...prev,
                      offset: /^\d+$/.test(v) ? Number(v) : undefined,
                    }),
                    replace: true,
                  });
                }}
              />
            </label>
            <input
              type="text"
              className="search-input"
              placeholder="Filter by key…"
              value={keyFilter}
              onChange={(e) => {
                const v = e.target.value;
                void navigate({
                  search: (prev) => ({ ...prev, key: v || undefined }),
                  replace: true,
                });
              }}
            />
          </div>
        </div>

        <div className="table-wrap">
          <table>
            <thead>
              <tr>
                <th>Offset</th>
                <th>Time</th>
                <th>Key</th>
                <th>Payload</th>
              </tr>
            </thead>
            <tbody>
              {records.length === 0 ? (
                <tr>
                  <td colSpan={4} className="mut">
                    {readQuery.isFetching ? 'Reading stream…' : 'No records in this partition/range.'}
                  </td>
                </tr>
              ) : (
                records.map((r, i) => (
                  <tr key={`${r.partition}-${r.offset}-${i}`}>
                    <td className="num">
                      <strong>{r.offset}</strong>
                    </td>
                    <td className="mono mut" style={{ whiteSpace: 'nowrap' }}>
                      {fmtTsNs(r.ts_ns)}
                    </td>
                    <td className="mono">{r.key ?? '—'}</td>
                    <td className="mono" style={{ fontSize: 11.5, wordBreak: 'break-all' }}>
                      {(r.payload_utf8 ?? r.payload_b64).slice(0, 240)}
                    </td>
                  </tr>
                ))
              )}
            </tbody>
          </table>
        </div>
      </Panel>
    </>
  );
}
