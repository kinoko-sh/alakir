import { useMemo, useState } from 'react';
import { Link, useNavigate, useParams, useSearch } from '@tanstack/react-router';
import { useQueryClient } from '@tanstack/react-query';
import { apiFetch } from '../api/client';
import type {
  SandboxCapability,
  SandboxExecSummary,
  SandboxSessionInfo,
} from '../api/generated';
import { queryKeys, useClusterState, useSandboxes } from '../api/queries';
import { buildApps } from '../lib/apps';
import { fmtBytes, fmtDurationMs, fmtRelMs } from '../lib/format';
import { AppCrumb, useResolvedApp } from '../components/AppCrumb';
import { Badge, CodeBlock, EmptyState, Panel, StatCard, useToast } from '../components/Primitives';
import { useTopbar } from '../components/Shell';

interface SandboxCapRow {
  kind: 'Service' | 'Worker';
  name: string;
  appId: string;
  appName: string;
  cap: SandboxCapability;
}

function fmtCmd(cmd: string[] | undefined): string {
  return cmd && cmd.length ? cmd.join(' ') : '—';
}

function shortDigest(d: string): string {
  return d.length > 22 ? `${d.slice(0, 18)}…` : d;
}

function SessionsTable({
  sessions,
  stoppingId,
  onStop,
}: {
  sessions: SandboxSessionInfo[];
  stoppingId: string | null;
  onStop: (s: SandboxSessionInfo) => void;
}) {
  return (
    <div className="table-wrap">
      <table>
        <thead>
          <tr>
            <th>Session</th>
            <th>Service / Alloc</th>
            <th>Node</th>
            <th>Command</th>
            <th>Port / DB / Egress</th>
            <th>Last Active</th>
            <th>Idle TTL</th>
            <th style={{ textAlign: 'right' }}>Action</th>
          </tr>
        </thead>
        <tbody>
          {sessions.length === 0 ? (
            <tr>
              <td colSpan={8} className="mut">
                No active preview sandbox sessions.
              </td>
            </tr>
          ) : (
            sessions.map((s) => (
              <tr key={`${s.node_id}:${s.id}`}>
                <td className="mono">
                  <strong>{s.id}</strong>
                </td>
                <td className="mono">
                  {s.service ?? '—'}{' '}
                  <span className="mut">#{s.alloc_id}</span>
                </td>
                <td className="mono">n{s.node_id}</td>
                <td className="mono" style={{ maxWidth: 260, overflow: 'hidden', textOverflow: 'ellipsis' }}>
                  {fmtCmd(s.cmd)}
                </td>
                <td className="mono" style={{ fontSize: 11.5 }}>
                  <Badge tone="run">:{s.port}</Badge>{' '}
                  {s.db && <Badge tone="ok">{s.db}</Badge>}{' '}
                  {(s.egress?.length ?? 0) > 0 ? (
                    <Badge tone="warn">{s.egress?.length ?? 0} egress</Badge>
                  ) : (
                    <Badge tone="mut">air-gapped</Badge>
                  )}
                </td>
                <td className="mono mut">{fmtRelMs(s.last_used_ms)}</td>
                <td className="num">{fmtDurationMs(s.idle_timeout_ms)}</td>
                <td style={{ textAlign: 'right' }}>
                  <button
                    type="button"
                    className="btn btn-xs btn-danger"
                    disabled={stoppingId === s.id}
                    onClick={() => onStop(s)}
                  >
                    {stoppingId === s.id ? 'Stopping…' : 'Stop'}
                  </button>
                </td>
              </tr>
            ))
          )}
        </tbody>
      </table>
    </div>
  );
}

function ExecsView({
  execs,
  selectedId,
  onSelect,
}: {
  execs: SandboxExecSummary[];
  selectedId?: string;
  onSelect: (id: string | undefined) => void;
}) {
  const { copy } = useToast();
  const selected = selectedId ? execs.find((e) => e.id === selectedId) ?? null : null;

  return (
    <div className={selected ? 'detail-split' : undefined}>
      <div className="table-wrap">
        <table>
          <thead>
            <tr>
              <th>Exec ID</th>
              <th>Status</th>
              <th>Service / Alloc</th>
              <th>Node</th>
              <th>Command</th>
              <th>Duration</th>
              <th>Finished</th>
            </tr>
          </thead>
          <tbody>
            {execs.length === 0 ? (
              <tr>
                <td colSpan={7} className="mut">
                  No recent sandbox executions recorded on cluster nodes yet.
                </td>
              </tr>
            ) : (
              execs.map((e) => {
                const ok = !e.timed_out && e.exit_code === 0;
                return (
                  <tr
                    key={`${e.node_id}:${e.id}`}
                    className={`clickable${selected?.id === e.id ? ' selected-row' : ''}`}
                    onClick={() => onSelect(selected?.id === e.id ? undefined : e.id)}
                  >
                    <td className="mono">
                      <strong>{e.id}</strong>
                    </td>
                    <td>
                      <Badge tone={e.timed_out ? 'warn' : ok ? 'ok' : 'bad'}>
                        {e.timed_out ? 'TIMEOUT' : `exit ${e.exit_code}`}
                      </Badge>
                    </td>
                    <td className="mono">
                      {e.service ?? '—'} <span className="mut">#{e.alloc_id}</span>
                    </td>
                    <td className="mono">n{e.node_id}</td>
                    <td
                      className="mono"
                      style={{ maxWidth: 260, overflow: 'hidden', textOverflow: 'ellipsis' }}
                    >
                      {fmtCmd(e.cmd)}
                    </td>
                    <td className="num">{fmtDurationMs(e.duration_ms)}</td>
                    <td className="mono mut">{fmtRelMs(e.finished_at_ms)}</td>
                  </tr>
                );
              })
            )}
          </tbody>
        </table>
      </div>

      {selected && (
        <Panel
          title={`Exec · ${selected.id}`}
          meta={`node ${selected.node_id} · alloc #${selected.alloc_id}`}
          actions={
            <button type="button" className="btn btn-xs" onClick={() => onSelect(undefined)}>
              Close
            </button>
          }
        >
          <div className="panel-body" style={{ display: 'flex', flexDirection: 'column', gap: 12 }}>
            <div style={{ display: 'flex', gap: 8, flexWrap: 'wrap', alignItems: 'center' }}>
              <Badge tone={selected.timed_out ? 'warn' : selected.exit_code === 0 ? 'ok' : 'bad'}>
                {selected.timed_out ? 'TIMEOUT' : `exit ${selected.exit_code}`}
              </Badge>
              <Badge tone="mut">{fmtDurationMs(selected.duration_ms)}</Badge>
              {selected.service && <Badge tone="type">{selected.service}</Badge>}
              {selected.db && <Badge tone="ok">DB {selected.db}</Badge>}
            </div>

            <div>
              <div className="stat-lbl" style={{ marginBottom: 4 }}>
                Command
              </div>
              <CodeBlock>{fmtCmd(selected.cmd)}</CodeBlock>
            </div>

            {selected.layer_digest && (
              <div>
                <div className="stat-lbl" style={{ marginBottom: 4 }}>
                  Captured CAS Layer
                </div>
                <div style={{ display: 'flex', alignItems: 'center', gap: 8 }}>
                  <code className="mono">{shortDigest(selected.layer_digest)}</code>
                  <button
                    type="button"
                    className="btn btn-xs"
                    onClick={() => copy(selected.layer_digest!, 'CAS layer digest')}
                  >
                    Copy Digest
                  </button>
                </div>
              </div>
            )}

            <div>
              <div className="stat-lbl" style={{ marginBottom: 4 }}>
                Egress Audit Log ({selected.connects?.length ?? 0})
              </div>
              {(selected.connects?.length ?? 0) === 0 ? (
                <div className="mono mut" style={{ fontSize: 12 }}>
                  No outbound connections (air-gapped or unused).
                </div>
              ) : (
                <CodeBlock>{(selected.connects ?? []).join('\n')}</CodeBlock>
              )}
            </div>
          </div>
        </Panel>
      )}
    </div>
  );
}

function CapabilitiesTable({
  rows,
  showAppLink,
}: {
  rows: SandboxCapRow[];
  showAppLink: boolean;
}) {
  return (
    <div className="table-wrap">
      <table>
        <thead>
          <tr>
            <th>Workload</th>
            <th>Limits</th>
            <th>Timeout / Disk</th>
            <th>Capture Layer</th>
            <th>Egress Allowlist</th>
            <th>Databases</th>
          </tr>
        </thead>
        <tbody>
          {rows.length === 0 ? (
            <tr>
              <td colSpan={6} className="mut">
                No workloads declare <code>capabilities.sandbox</code>.
              </td>
            </tr>
          ) : (
            rows.map((r) => (
              <tr key={`${r.kind}:${r.name}`}>
                <td className="mono">
                  <Badge tone={r.kind === 'Service' ? 'type' : 'mut'}>{r.kind}</Badge>{' '}
                  {showAppLink ? (
                    <Link
                      to="/apps/$appId/sandboxes"
                      params={{ appId: r.appId }}
                      style={{ fontWeight: 700 }}
                    >
                      {r.name}
                    </Link>
                  ) : (
                    <strong>{r.name}</strong>
                  )}
                </td>
                <td className="mono">
                  {r.cap.max_concurrent ?? 8} max · {r.cap.max_memory_mb ?? 512} MiB ·{' '}
                  {r.cap.max_cpu_millicores ?? 1000}m
                </td>
                <td className="mono">
                  {fmtDurationMs(r.cap.max_timeout_ms ?? 60_000)} · {r.cap.max_disk_mb ?? 512} MiB
                </td>
                <td>
                  <Badge tone={r.cap.allow_capture_layer ? 'ok' : 'mut'}>
                    {r.cap.allow_capture_layer ? 'allowed' : 'denied'}
                  </Badge>
                </td>
                <td className="mono" style={{ fontSize: 11.5 }}>
                  {(r.cap.egress?.length ?? 0) > 0 ? (
                    (r.cap.egress ?? []).join(', ')
                  ) : (
                    <span className="mut">air-gapped</span>
                  )}
                </td>
                <td className="mono" style={{ fontSize: 11.5 }}>
                  {(r.cap.databases?.length ?? 0) > 0 ? (
                    (r.cap.databases ?? []).join(', ')
                  ) : (
                    <span className="mut">none</span>
                  )}
                </td>
              </tr>
            ))
          )}
        </tbody>
      </table>
    </div>
  );
}

export function SysSandboxesPage() {
  const search = useSearch({ from: '/system/sandboxes' });
  const navigate = useNavigate({ from: '/system/sandboxes' });
  const qc = useQueryClient();
  const { toast } = useToast();
  const stateQuery = useClusterState();
  const sbQuery = useSandboxes();
  const [stoppingId, setStoppingId] = useState<string | null>(null);

  const tab = search.tab ?? 'sessions';
  const q = (search.q ?? '').trim().toLowerCase();

  const actions = useMemo(
    () => (
      <button type="button" className="btn" onClick={() => void sbQuery.refetch()}>
        Refresh
      </button>
    ),
    [sbQuery],
  );
  useTopbar(
    <>
      <span className="mut" style={{ fontWeight: 500 }}>
        System
      </span>
      <span className="sep">/</span>
      <span>Ephemeral Sandboxes</span>
    </>,
    actions,
  );

  const nodes = useMemo(
    () => Object.values(sbQuery.data?.nodes ?? {}).sort((a, b) => a.node_id - b.node_id),
    [sbQuery.data?.nodes],
  );

  const capRows = useMemo<SandboxCapRow[]>(() => {
    const apps = buildApps(stateQuery.data?.state, [], { showInternal: true });
    const out: SandboxCapRow[] = [];
    for (const app of apps) {
      for (const s of app.services) {
        if (s.spec.capabilities?.sandbox) {
          out.push({
            kind: 'Service',
            name: s.name,
            appId: app.id,
            appName: app.name,
            cap: s.spec.capabilities.sandbox,
          });
        }
      }
      for (const w of app.workers) {
        if (w.spec.capabilities?.sandbox) {
          out.push({
            kind: 'Worker',
            name: w.name,
            appId: app.id,
            appName: app.name,
            cap: w.spec.capabilities.sandbox,
          });
        }
      }
    }
    return out.sort((a, b) => a.name.localeCompare(b.name));
  }, [stateQuery.data?.state]);

  const sessions = useMemo(() => {
    const base = [...(sbQuery.data?.sessions ?? [])].sort(
      (a, b) => b.last_used_ms - a.last_used_ms || a.id.localeCompare(b.id),
    );
    return base.filter(
      (s) =>
        (search.node == null || s.node_id === search.node) &&
        (!search.service || s.service === search.service) &&
        (!q ||
          `${s.id} ${s.service ?? ''} ${(s.cmd ?? []).join(' ')} ${s.db ?? ''}`
            .toLowerCase()
            .includes(q)),
    );
  }, [q, sbQuery.data?.sessions, search.node, search.service]);

  const execs = useMemo(() => {
    const base = [...(sbQuery.data?.recent_execs ?? [])].sort(
      (a, b) => b.finished_at_ms - a.finished_at_ms || b.id.localeCompare(a.id),
    );
    return base.filter(
      (e) =>
        (search.node == null || e.node_id === search.node) &&
        (!search.service || e.service === search.service) &&
        (!q ||
          `${e.id} ${e.service ?? ''} ${(e.cmd ?? []).join(' ')} ${e.db ?? ''} ${e.layer_digest ?? ''}`
            .toLowerCase()
            .includes(q)),
    );
  }, [q, sbQuery.data?.recent_execs, search.node, search.service]);

  const filteredCaps = useMemo(
    () =>
      capRows.filter(
        (r) =>
          (!search.service || r.name === search.service) &&
          (!q ||
            `${r.name} ${r.appName} ${(r.cap.egress ?? []).join(' ')} ${(r.cap.databases ?? []).join(' ')}`
              .toLowerCase()
              .includes(q)),
      ),
    [capRows, q, search.service],
  );

  const activeExecs = nodes.reduce((acc, n) => acc + n.active_execs, 0);
  const maxConc = nodes.reduce((acc, n) => acc + n.node_max_concurrent, 0);
  const cacheUsed = nodes.reduce((acc, n) => acc + n.layer_cache.used, 0);
  const cacheCap = nodes.reduce((acc, n) => acc + n.layer_cache.capacity, 0);
  const cacheEntries = nodes.reduce((acc, n) => acc + n.layer_cache.entries, 0);
  const linuxIsolated = nodes.filter((n) => n.linux_isolation).length;

  const stopSession = async (s: SandboxSessionInfo) => {
    if (!window.confirm(`Stop preview sandbox session ${s.id} on node ${s.node_id}?`)) return;
    setStoppingId(s.id);
    try {
      await apiFetch(
        'DELETE',
        `/v1/sandboxes/sessions/${s.node_id}/${encodeURIComponent(s.id)}`,
      );
      toast(`Stopped sandbox session ${s.id}`);
      void qc.invalidateQueries({ queryKey: queryKeys.sandboxes });
    } catch (e) {
      toast(e instanceof Error ? e.message : String(e));
    } finally {
      setStoppingId(null);
    }
  };

  return (
    <>
      <div className="spark-grid-4">
        <StatCard
          label="Live Preview Sessions"
          delta="idle-reaped"
          deltaTone={sessions.length > 0 ? 'ok' : undefined}
          value={sbQuery.data?.sessions?.length ?? 0}
          sub={`across ${nodes.length} node${nodes.length === 1 ? '' : 's'}`}
        />
        <StatCard
          label="Active Execs"
          delta={`cap ${maxConc || '—'}`}
          value={activeExecs}
          sub={`${sbQuery.data?.recent_execs?.length ?? 0} recent completed`}
        />
        <StatCard
          label="Sandbox Workloads"
          delta="deny-by-default"
          value={capRows.length}
          sub="with capabilities.sandbox"
        />
        <StatCard
          label="CAS Layer Cache"
          delta={linuxIsolated > 0 ? `linux ns (${linuxIsolated}/${nodes.length})` : 'host'}
          deltaTone={linuxIsolated > 0 ? 'ok' : undefined}
          value={fmtBytes(cacheUsed)}
          sub={`${cacheEntries} unpacked · cap ${fmtBytes(cacheCap)}`}
        />
      </div>

      <div className="tabs">
        {(['sessions', 'execs', 'capabilities'] as const).map((t) => (
          <button
            key={t}
            type="button"
            className={`tab${tab === t ? ' active' : ''}`}
            onClick={() =>
              void navigate({
                search: (prev) => ({ ...prev, tab: t, exec: undefined }),
                replace: true,
              })
            }
          >
            {t === 'sessions'
              ? 'Live Sessions'
              : t === 'execs'
                ? 'Recent Execs'
                : 'Capabilities'}
            <span className="cnt">
              {t === 'sessions'
                ? sessions.length
                : t === 'execs'
                  ? execs.length
                  : filteredCaps.length}
            </span>
          </button>
        ))}
      </div>

      <Panel>
        <div className="toolbar">
          <div className="toolbar-left">
            <input
              type="text"
              className="search-input"
              placeholder="Filter by session, command, service, DB, digest…"
              value={search.q ?? ''}
              onChange={(e) => {
                const val = e.target.value;
                void navigate({
                  search: (prev) => ({ ...prev, q: val || undefined }),
                  replace: true,
                });
              }}
            />
            {nodes.length > 1 && (
              <select
                value={search.node ?? ''}
                onChange={(e) => {
                  const v = e.target.value;
                  void navigate({
                    search: (prev) => ({ ...prev, node: v ? Number(v) : undefined }),
                    replace: true,
                  });
                }}
              >
                <option value="">All nodes ({nodes.length})</option>
                {nodes.map((n) => (
                  <option key={n.node_id} value={n.node_id}>
                    Node {n.node_id} ({n.sessions?.length ?? 0} sess · {n.active_execs} exec)
                  </option>
                ))}
              </select>
            )}
          </div>
          <div className="toolbar-right">
            <span className="mono mut" style={{ fontSize: 11.5 }}>
              zero Core Raft writes · OverlayFS + cgroup v2
            </span>
          </div>
        </div>

        {tab === 'sessions' ? (
          <SessionsTable sessions={sessions} stoppingId={stoppingId} onStop={(s) => void stopSession(s)} />
        ) : tab === 'execs' ? (
          <ExecsView
            execs={execs}
            selectedId={search.exec}
            onSelect={(id) =>
              void navigate({
                search: (prev) => ({ ...prev, exec: id }),
                replace: true,
              })
            }
          />
        ) : (
          <CapabilitiesTable rows={filteredCaps} showAppLink />
        )}
      </Panel>
    </>
  );
}

export function AppSandboxesPage() {
  const { appId } = useParams({ from: '/apps/$appId/sandboxes' });
  const search = useSearch({ from: '/apps/$appId/sandboxes' });
  const navigate = useNavigate({ from: '/apps/$appId/sandboxes' });
  const qc = useQueryClient();
  const { toast } = useToast();
  const { app, isLoading } = useResolvedApp(appId);
  const sbQuery = useSandboxes();
  const [stoppingId, setStoppingId] = useState<string | null>(null);

  const tab = search.tab ?? 'sessions';
  const q = (search.q ?? '').trim().toLowerCase();

  const crumb = useMemo(() => <AppCrumb app={app} appId={appId} tail="Sandboxes" />, [app, appId]);
  const actions = useMemo(
    () => (
      <button type="button" className="btn" onClick={() => void sbQuery.refetch()}>
        Refresh
      </button>
    ),
    [sbQuery],
  );
  useTopbar(crumb, actions);

  const svcNames = useMemo(
    () => new Set([...(app?.services.map((s) => s.name) ?? []), ...(app?.workers.map((w) => w.name) ?? [])]),
    [app],
  );
  const allocIds = useMemo(() => new Set(app?.allocs.map((a) => a.id) ?? []), [app]);

  const belongs = (service: string | null | undefined, allocId: number) =>
    (service != null && svcNames.has(service)) || allocIds.has(allocId);

  const sessions = useMemo(
    () =>
      [...(sbQuery.data?.sessions ?? [])]
        .filter((s) => belongs(s.service, s.alloc_id))
        .filter(
          (s) => !q || `${s.id} ${(s.cmd ?? []).join(' ')} ${s.db ?? ''}`.toLowerCase().includes(q),
        )
        .sort((a, b) => b.last_used_ms - a.last_used_ms),
    [allocIds, q, sbQuery.data?.sessions, svcNames],
  );

  const execs = useMemo(
    () =>
      [...(sbQuery.data?.recent_execs ?? [])]
        .filter((e) => belongs(e.service, e.alloc_id))
        .filter(
          (e) => !q || `${e.id} ${(e.cmd ?? []).join(' ')} ${e.db ?? ''}`.toLowerCase().includes(q),
        )
        .sort((a, b) => b.finished_at_ms - a.finished_at_ms),
    [allocIds, q, sbQuery.data?.recent_execs, svcNames],
  );

  const capRows = useMemo<SandboxCapRow[]>(() => {
    if (!app) return [];
    const out: SandboxCapRow[] = [];
    for (const s of app.services) {
      if (s.spec.capabilities?.sandbox) {
        out.push({
          kind: 'Service',
          name: s.name,
          appId: app.id,
          appName: app.name,
          cap: s.spec.capabilities.sandbox,
        });
      }
    }
    for (const w of app.workers) {
      if (w.spec.capabilities?.sandbox) {
        out.push({
          kind: 'Worker',
          name: w.name,
          appId: app.id,
          appName: app.name,
          cap: w.spec.capabilities.sandbox,
        });
      }
    }
    return out;
  }, [app]);

  if (!app) {
    return <EmptyState>{isLoading ? 'Loading…' : `App "${appId}" not found.`}</EmptyState>;
  }

  const stopSession = async (s: SandboxSessionInfo) => {
    if (!window.confirm(`Stop preview sandbox session ${s.id}?`)) return;
    setStoppingId(s.id);
    try {
      await apiFetch(
        'DELETE',
        `/v1/sandboxes/sessions/${s.node_id}/${encodeURIComponent(s.id)}`,
      );
      toast(`Stopped sandbox session ${s.id}`);
      void qc.invalidateQueries({ queryKey: queryKeys.sandboxes });
    } catch (e) {
      toast(e instanceof Error ? e.message : String(e));
    } finally {
      setStoppingId(null);
    }
  };

  const maxConc = capRows.reduce((m, r) => Math.max(m, r.cap.max_concurrent ?? 8), 0);

  return (
    <>
      <div className="spark-grid-4">
        <StatCard label="Live Sessions" delta="preview" value={sessions.length} sub="HTTP preview sandboxes" />
        <StatCard label="Recent Execs" delta="one-shot" value={execs.length} sub="newest first" />
        <StatCard
          label="Capability Status"
          delta={capRows.length ? 'enabled' : 'disabled'}
          deltaTone={capRows.length ? 'ok' : undefined}
          value={capRows.length ? `${maxConc} max/alloc` : 'Off'}
          sub={`${capRows.length} enabled workload${capRows.length === 1 ? '' : 's'}`}
        />
        <StatCard
          label="Egress Policy"
          value={
            capRows.some((r) => (r.cap.egress?.length ?? 0) > 0)
              ? `${new Set(capRows.flatMap((r) => r.cap.egress ?? [])).size} hosts`
              : 'Air-gapped'
          }
          sub="Unix-socket CONNECT proxy"
        />
      </div>

      <div className="tabs">
        {(['sessions', 'execs', 'capabilities'] as const).map((t) => (
          <button
            key={t}
            type="button"
            className={`tab${tab === t ? ' active' : ''}`}
            onClick={() =>
              void navigate({
                search: (prev) => ({ ...prev, tab: t, exec: undefined }),
                replace: true,
              })
            }
          >
            {t === 'sessions'
              ? 'Live Sessions'
              : t === 'execs'
                ? 'Recent Execs'
                : 'Capabilities'}
            <span className="cnt">
              {t === 'sessions' ? sessions.length : t === 'execs' ? execs.length : capRows.length}
            </span>
          </button>
        ))}
      </div>

      <Panel>
        <div className="toolbar">
          <div className="toolbar-left">
            <input
              type="text"
              className="search-input"
              placeholder="Filter sessions & execs…"
              value={search.q ?? ''}
              onChange={(e) => {
                const val = e.target.value;
                void navigate({
                  search: (prev) => ({ ...prev, q: val || undefined }),
                  replace: true,
                });
              }}
            />
          </div>
          <div className="toolbar-right">
            <Link to="/system/sandboxes" className="btn btn-xs">
              All Cluster Sandboxes →
            </Link>
          </div>
        </div>

        {tab === 'sessions' ? (
          <SessionsTable sessions={sessions} stoppingId={stoppingId} onStop={(s) => void stopSession(s)} />
        ) : tab === 'execs' ? (
          <ExecsView
            execs={execs}
            selectedId={search.exec}
            onSelect={(id) =>
              void navigate({
                search: (prev) => ({ ...prev, exec: id }),
                replace: true,
              })
            }
          />
        ) : (
          <CapabilitiesTable rows={capRows} showAppLink={false} />
        )}
      </Panel>
    </>
  );
}
