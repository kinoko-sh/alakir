import { useMemo } from 'react';
import { useNavigate, useSearch } from '@tanstack/react-router';
import { useQueryClient } from '@tanstack/react-query';
import { apiFetch } from '../api/client';
import type { DiskCategory, NodeDiskMetrics } from '../api/generated';
import { useClusterState, useCosts, useMetrics } from '../api/queries';
import { fmtBytes, fmtWgIp } from '../lib/format';
import { useMetricsHistory } from '../lib/metricsHistory';
import { Badge, EmptyState, Panel, StatCard, useToast } from '../components/Primitives';
import { useTopbar } from '../components/Shell';

const DISK_CAT_COLORS: Record<string, string> = {
  'nix-store': '#1b4fd8',
  'nix-cache': '#0f766e',
  cas: '#7c3aed',
  'do-shards': '#c25e00',
  'neon-pg': '#157a3c',
  'raft-wal': '#10263a',
  journald: '#b45309',
  'os-other': '#9aa6b2',
};

function DiskBar({
  totalBytes,
  breakdown,
  height = 8,
}: {
  totalBytes: number;
  breakdown: readonly DiskCategory[];
  height?: number;
}) {
  if (!totalBytes) return <div className="mut" style={{ fontSize: 11 }}>sampling…</div>;
  return (
    <div
      style={{
        display: 'flex',
        width: '100%',
        height,
        background: '#eceae2',
        border: '1px solid var(--rule)',
        borderRadius: 3,
        overflow: 'hidden',
      }}
    >
      {breakdown
        .filter((c) => c.bytes > 0)
        .map((c) => {
          const pct = Math.max(0.4, (c.bytes / totalBytes) * 100);
          return (
            <div
              key={c.id}
              title={`${c.label}: ${fmtBytes(c.bytes)}`}
              style={{
                width: `${pct.toFixed(2)}%`,
                background: DISK_CAT_COLORS[c.id] ?? '#64748b',
                height: '100%',
              }}
            />
          );
        })}
    </div>
  );
}

export function SysClusterPage() {
  const search = useSearch({ from: '/system/cluster' });
  const navigate = useNavigate({ from: '/system/cluster' });
  const qc = useQueryClient();
  const { toast } = useToast();

  const stateQuery = useClusterState();
  const metricsQuery = useMetrics();
  const costsQuery = useCosts();
  const hist = useMetricsHistory();

  const tab = search.tab ?? 'nodes';
  const selNode = search.node;

  const backupRaft = async () => {
    try {
      await apiFetch('POST', '/v1/raft/backup', {});
      toast('Triggered Core Raft S3 backup');
    } catch (e) {
      toast(e instanceof Error ? e.message : String(e));
    }
  };

  const nodeAct = async (id: number, act: 'drain' | 'undrain') => {
    try {
      await apiFetch('POST', `/v1/nodes/${id}/${act}`, {});
      toast(`node-${id}: ${act}`);
      void qc.invalidateQueries();
    } catch (e) {
      toast(e instanceof Error ? e.message : String(e));
    }
  };

  const actions = useMemo(
    () => (
      <button type="button" className="btn" onClick={() => void backupRaft()}>
        Backup Raft to S3
      </button>
    ),
    [],
  );
  useTopbar(
    <>
      <span className="mut" style={{ fontWeight: 500 }}>
        System
      </span>
      <span className="sep">/</span>
      <span>Cluster &amp; Nodes</span>
    </>,
    actions,
  );

  const st = stateQuery.data;
  if (!st) {
    return <EmptyState>Loading cluster state…</EmptyState>;
  }

  const nodes = Object.values(st.state.nodes ?? {}).sort((a, b) => a.id - b.id);
  const h = metricsQuery.data?.host;
  const memPct = h?.mem_total_bytes ? Math.round((h.mem_used_bytes / h.mem_total_bytes) * 100) : 0;

  const nodeDisks: Record<number, NodeDiskMetrics> = { ...(costsQuery.data?.node_disks ?? {}) };
  if (metricsQuery.data?.disk && !nodeDisks[st.node_id]) {
    nodeDisks[st.node_id] = metricsQuery.data.disk;
  }
  const diskList = Object.entries(nodeDisks)
    .map(([id, d]) => ({ id: Number(id), ...d }))
    .sort((a, b) => a.id - b.id);

  const totalUsed = diskList.reduce((acc, d) => acc + d.used_bytes, 0);
  const totalCap = diskList.reduce((acc, d) => acc + d.total_bytes, 0);
  const clusterDiskPct = totalCap ? Math.round((totalUsed / totalCap) * 100) : 0;

  const activeDisk = selNode !== undefined ? nodeDisks[selNode] : undefined;
  const breakdownRows: DiskCategory[] = activeDisk
    ? [...(activeDisk.breakdown ?? [])].sort((a, b) => b.bytes - a.bytes)
    : Array.from(
        diskList
          .flatMap((d) => d.breakdown ?? [])
          .reduce((map, c) => {
            const prev = map.get(c.id);
            if (!prev) map.set(c.id, { ...c });
            else prev.bytes += c.bytes;
            return map;
          }, new Map<string, DiskCategory>())
          .values(),
      ).sort((a, b) => b.bytes - a.bytes);

  return (
    <>
      <div className="spark-grid-4">
        <StatCard
          label="Raft Quorum"
          delta={`term ${st.term}`}
          deltaTone="ok"
          value={`${(st.voters ?? []).length} voters`}
          sub={`leader: node-${st.leader_id ?? '?'} · idx ${st.applied_index}`}
        />
        <StatCard
          label="Host Memory"
          value={`${memPct}%`}
          series={hist.hostMemPct}
          stroke="#1b4fd8"
          sub={h ? `${fmtBytes(h.mem_used_bytes)} / ${fmtBytes(h.mem_total_bytes)}` : '—'}
        />
        <StatCard
          label="Host Load (1m)"
          value={(h?.load_avg[0] ?? 0).toFixed(2)}
          series={hist.hostLoad}
          stroke="#10263a"
          sub={`node-${st.node_id} · ${Object.keys(st.state.certs ?? {}).length} TLS certs`}
        />
        <StatCard
          label="Cluster Disk"
          value={`${clusterDiskPct}%`}
          sub={diskList.length ? `${fmtBytes(totalUsed)} / ${fmtBytes(totalCap)}` : 'sampling…'}
        />
      </div>

      <div className="tabs">
        {(
          [
            ['nodes', `Nodes (${nodes.length})`],
            ['raft', 'Raft Consensus'],
            ['routes', `Routes (${st.routes.length})`],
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

      {tab === 'raft' ? (
        <Panel title="Core Raft Consensus State" meta={`term ${st.term}`}>
          <div className="panel-body">
            <div className="kv-row">
              <span className="kv-k">Leader Node</span>
              <span className="kv-v">{st.leader_id ? `node-${st.leader_id}` : 'election'}</span>
            </div>
            <div className="kv-row">
              <span className="kv-k">Leader Ready</span>
              <span className="kv-v">{st.leader_ready ? 'yes' : 'no'}</span>
            </div>
            <div className="kv-row">
              <span className="kv-k">Applied / Durable Index</span>
              <span className="kv-v">
                {st.applied_index} / {st.durable_applied_index ?? st.applied_index}
              </span>
            </div>
            <div className="kv-row">
              <span className="kv-k">Voters</span>
              <span className="kv-v">{(st.voters ?? []).map((v) => `node-${v}`).join(', ') || '—'}</span>
            </div>
            <div className="kv-row">
              <span className="kv-k">Learners</span>
              <span className="kv-v">{(st.learners ?? []).map((v) => `node-${v}`).join(', ') || '—'}</span>
            </div>
            <div className="kv-row">
              <span className="kv-k">WireGuard PSK (PQC)</span>
              <span className="kv-v">{st.state.wg_psk_enabled ? 'enabled' : 'disabled'}</span>
            </div>
          </div>
        </Panel>
      ) : tab === 'routes' ? (
        <Panel title="Ingress Routing Table" meta={`${st.routes.length} routes`}>
          <div className="table-wrap">
            <table>
              <thead>
                <tr>
                  <th>Host</th>
                  <th>Path Prefix</th>
                  <th>Backends</th>
                </tr>
              </thead>
              <tbody>
                {st.routes.length === 0 ? (
                  <tr>
                    <td colSpan={3} className="mut">
                      No public Ingress routes configured.
                    </td>
                  </tr>
                ) : (
                  st.routes.map((r, i) => (
                    <tr key={`${r.host}-${r.path_prefix}-${i}`}>
                      <td className="mono">
                        <strong>{r.host}</strong>
                      </td>
                      <td className="mono">{r.path_prefix}</td>
                      <td className="mono">
                        {r.backends.map((b) => `alloc-${b.alloc_id}@${fmtWgIp(b.wg_ip)}:${b.port}`).join(', ') || '—'}
                      </td>
                    </tr>
                  ))
                )}
              </tbody>
            </table>
          </div>
        </Panel>
      ) : (
        <>
          <Panel title="Cluster Nodes" meta="WireGuard mesh · Raft control plane">
            <div className="table-wrap">
              <table>
                <thead>
                  <tr>
                    <th>Node</th>
                    <th>Role</th>
                    <th>WireGuard IP</th>
                    <th>Control</th>
                    <th>Capacity</th>
                    <th>Disk</th>
                    <th>Status</th>
                    <th style={{ textAlign: 'right' }}>Actions</th>
                  </tr>
                </thead>
                <tbody>
                  {nodes.map((n) => {
                    const d = nodeDisks[n.id];
                    const selected = selNode === n.id;
                    return (
                      <tr
                        key={n.id}
                        className={`clickable${selected ? ' selected-row' : ''}`}
                        onClick={() =>
                          void navigate({
                            search: (prev) => ({ ...prev, node: selected ? undefined : n.id }),
                            replace: true,
                          })
                        }
                      >
                        <td className="mono">
                          <strong>node-{n.id}</strong>{' '}
                          {n.id === st.leader_id && <Badge tone="run">LEADER</Badge>}
                        </td>
                        <td>{n.role}</td>
                        <td className="mono">{fmtWgIp(n.wg_ip)}</td>
                        <td className="mono">{n.control_addr}</td>
                        <td className="num">
                          {n.capacity.cpu_millicores / 1000} vCPU ·{' '}
                          {(n.capacity.memory_mb / 1024).toFixed(1)} GiB
                        </td>
                        <td style={{ minWidth: 150 }}>
                          {d ? (
                            <>
                              <div className="mono" style={{ fontSize: 11, marginBottom: 3 }}>
                                {fmtBytes(d.used_bytes)} / {fmtBytes(d.total_bytes)} (
                                {d.usage_pct.toFixed(0)}%)
                              </div>
                              <DiskBar totalBytes={d.total_bytes} breakdown={d.breakdown ?? []} height={5} />
                            </>
                          ) : (
                            <span className="mut">—</span>
                          )}
                        </td>
                        <td>
                          <Badge tone={n.status === 'Ready' ? 'ok' : 'warn'}>{n.status}</Badge>
                        </td>
                        <td style={{ textAlign: 'right' }} onClick={(e) => e.stopPropagation()}>
                          <button
                            type="button"
                            className="btn btn-xs"
                            onClick={() =>
                              void nodeAct(n.id, n.status === 'Draining' ? 'undrain' : 'drain')
                            }
                          >
                            {n.status === 'Draining' ? 'Undrain' : 'Drain'}
                          </button>
                        </td>
                      </tr>
                    );
                  })}
                </tbody>
              </table>
            </div>
          </Panel>

          <Panel
            title="Disk Usage & Breakdown"
            meta={selNode !== undefined ? `filtered to node-${selNode}` : 'cluster total'}
            actions={
              <div style={{ display: 'flex', gap: 6 }}>
                <button
                  type="button"
                  className={`btn btn-xs${selNode === undefined ? ' btn-ink' : ''}`}
                  onClick={() =>
                    void navigate({ search: (prev) => ({ ...prev, node: undefined }), replace: true })
                  }
                >
                  All Nodes
                </button>
                {diskList.map((d) => (
                  <button
                    key={d.id}
                    type="button"
                    className={`btn btn-xs${selNode === d.id ? ' btn-ink' : ''}`}
                    onClick={() =>
                      void navigate({ search: (prev) => ({ ...prev, node: d.id }), replace: true })
                    }
                  >
                    node-{d.id} ({d.usage_pct.toFixed(0)}%)
                  </button>
                ))}
              </div>
            }
          >
            <div className="table-wrap">
              <table>
                <thead>
                  <tr>
                    <th>Source</th>
                    <th>Path</th>
                    <th style={{ textAlign: 'right' }}>Used</th>
                    <th style={{ textAlign: 'right' }}>Cap</th>
                  </tr>
                </thead>
                <tbody>
                  {breakdownRows.length === 0 ? (
                    <tr>
                      <td colSpan={4} className="mut">
                        Collecting disk breakdown from cluster nodes…
                      </td>
                    </tr>
                  ) : (
                    breakdownRows.map((c) => (
                      <tr key={c.id}>
                        <td>
                          <strong>{c.label}</strong>
                          {c.note && (
                            <div className="mut" style={{ fontSize: 11 }}>
                              {c.note}
                            </div>
                          )}
                        </td>
                        <td className="mono mut">{c.path}</td>
                        <td className="num" style={{ textAlign: 'right' }}>
                          <strong>{fmtBytes(c.bytes)}</strong>
                        </td>
                        <td className="num mut" style={{ textAlign: 'right' }}>
                          {c.cap_bytes ? `${fmtBytes(c.cap_bytes)} cap` : 'unbounded'}
                        </td>
                      </tr>
                    ))
                  )}
                </tbody>
              </table>
            </div>
          </Panel>
        </>
      )}
    </>
  );
}
