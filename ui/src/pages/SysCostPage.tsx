import { useNavigate, useSearch } from '@tanstack/react-router';
import { useCosts, useMetrics } from '../api/queries';
import { fmtBytes, fmtUptime, fmtUsd } from '../lib/format';
import { EmptyState, Panel, StatCard } from '../components/Primitives';
import { useTopbar } from '../components/Shell';

const SUBSYSTEM_LABELS: Record<string, string> = {
  do_shards: 'Durable Objects (Packed Shards)',
  postgres: 'Mini-Neon Postgres',
  streams: 'Alakir Streams & Telemetry',
  cas: 'Content-Addressable Store (CAS)',
  nix_cache: 'Signed Nix Binary Cache',
  raft: 'Core Raft Backup',
  other: 'Other',
};

export function SysCostPage() {
  const search = useSearch({ from: '/system/cost' });
  const navigate = useNavigate({ from: '/system/cost' });
  const costsQuery = useCosts();
  const metricsQuery = useMetrics();

  useTopbar(
    <>
      <span className="mut" style={{ fontWeight: 500 }}>
        System
      </span>
      <span className="sep">/</span>
      <span>Cost (AWS S3)</span>
    </>,
    <span className="mono mut" style={{ fontSize: 11.5 }}>
      AWS S3 Standard · $0.005/1k PUT · $0.0004/1k GET · $0.023/GB-mo
    </span>,
  );

  const selectedSnap =
    search.node !== undefined && costsQuery.data?.nodes?.[search.node]
      ? costsQuery.data.nodes[search.node]
      : costsQuery.data?.cluster_total ?? metricsQuery.data?.s3_cost;

  if (!selectedSnap) {
    return <EmptyState>Waiting for node S3 cost metrics…</EmptyState>;
  }

  const t = selectedSnap.total ?? {};
  const r = selectedSnap.rates ?? {
    put_list_per_1k_usd: 0.005,
    get_head_per_1k_usd: 0.0004,
    storage_per_gb_month_usd: 0.023,
  };
  const puts = t.puts ?? 0;
  const lists = t.lists ?? 0;
  const gets = t.gets ?? 0;
  const rangeGets = t.range_gets ?? 0;
  const heads = t.heads ?? 0;
  const deletes = t.deletes ?? 0;
  const classA = puts + lists;
  const classB = gets + rangeGets + heads;
  const up = Math.max(1, selectedSnap.uptime_secs ?? 0);
  const moScale = (30 * 86400) / up;

  const opsRows: Array<[string, number, string, number]> = [
    ['PUT (Class A)', puts, '$0.005 / 1k', (puts / 1000) * r.put_list_per_1k_usd],
    ['LIST (Class A)', lists, '$0.005 / 1k', (lists / 1000) * r.put_list_per_1k_usd],
    ['GET (Class B)', gets, '$0.0004 / 1k', (gets / 1000) * r.get_head_per_1k_usd],
    ['Range GET (Class B · 206)', rangeGets, '$0.0004 / 1k', (rangeGets / 1000) * r.get_head_per_1k_usd],
    ['HEAD (Class B)', heads, '$0.0004 / 1k', (heads / 1000) * r.get_head_per_1k_usd],
    ['DELETE (Free)', deletes, 'Free', 0],
  ];

  const subKeys = Object.keys(SUBSYSTEM_LABELS);
  const nodeEntries = Object.entries(costsQuery.data?.nodes ?? {}).sort(
    ([a], [b]) => Number(a) - Number(b),
  );

  return (
    <>
      <div className="spark-grid-4">
        <StatCard
          label="Projected S3 / Month"
          delta={search.node !== undefined ? `node-${search.node}` : `${nodeEntries.length || 1} nodes`}
          deltaTone="ok"
          value={fmtUsd(selectedSnap.estimated_monthly_total_usd)}
          sub={`req ${fmtUsd(selectedSnap.projected_monthly_request_cost_usd)} · storage ${fmtUsd(selectedSnap.estimated_monthly_storage_cost_usd)}`}
        />
        <StatCard
          label="Class A Ops (PUT/LIST)"
          value={classA.toLocaleString()}
          sub={`${fmtUsd((classA / 1000) * r.put_list_per_1k_usd)} since start · ${fmtBytes(t.bytes_put ?? 0)} up`}
        />
        <StatCard
          label="Class B Ops (GET/HEAD)"
          value={classB.toLocaleString()}
          sub={`${rangeGets.toLocaleString()} range GETs · ${fmtBytes(t.bytes_get ?? 0)} down`}
        />
        <StatCard
          label="Tracked S3 Storage"
          value={fmtBytes(selectedSnap.storage_bytes ?? 0)}
          sub={`${fmtUsd(selectedSnap.estimated_monthly_storage_cost_usd)}/mo · uptime ${fmtUptime(selectedSnap.uptime_secs)}`}
        />
      </div>

      <div className="detail-split">
        <Panel title="Operations & AWS S3 Pricing" meta="since node start · 30d run-rate projection">
          <div className="table-wrap">
            <table>
              <thead>
                <tr>
                  <th>Operation</th>
                  <th style={{ textAlign: 'right' }}>Count</th>
                  <th style={{ textAlign: 'right' }}>AWS Rate</th>
                  <th style={{ textAlign: 'right' }}>Cost So Far</th>
                  <th style={{ textAlign: 'right' }}>Proj. / Month</th>
                </tr>
              </thead>
              <tbody>
                {opsRows.map(([name, cnt, rate, cost]) => (
                  <tr key={name}>
                    <td>
                      <strong>{name}</strong>
                    </td>
                    <td className="num" style={{ textAlign: 'right' }}>
                      {cnt.toLocaleString()}
                    </td>
                    <td className="num mut" style={{ textAlign: 'right' }}>
                      {rate}
                    </td>
                    <td className="num" style={{ textAlign: 'right' }}>
                      {fmtUsd(cost)}
                    </td>
                    <td className="num" style={{ textAlign: 'right' }}>
                      <strong>{fmtUsd((selectedSnap.uptime_secs ?? 0) > 0 ? cost * moScale : 0)}</strong>
                    </td>
                  </tr>
                ))}
                <tr>
                  <td>
                    <strong>Storage (DO Packs + CAS)</strong>
                  </td>
                  <td className="num" style={{ textAlign: 'right' }}>
                    {fmtBytes(selectedSnap.storage_bytes ?? 0)}
                  </td>
                  <td className="num mut" style={{ textAlign: 'right' }}>
                    $0.023 / GB-mo
                  </td>
                  <td className="num mut" style={{ textAlign: 'right' }}>
                    —
                  </td>
                  <td className="num" style={{ textAlign: 'right' }}>
                    <strong>{fmtUsd(selectedSnap.estimated_monthly_storage_cost_usd)}</strong>
                  </td>
                </tr>
              </tbody>
            </table>
          </div>
        </Panel>

        <Panel title="Cost by Subsystem" meta="click a row to highlight via URL">
          <div className="table-wrap">
            <table>
              <thead>
                <tr>
                  <th>Subsystem</th>
                  <th style={{ textAlign: 'right' }}>PUT/LIST</th>
                  <th style={{ textAlign: 'right' }}>GET/RNG</th>
                  <th style={{ textAlign: 'right' }}>Proj. / Mo</th>
                </tr>
              </thead>
              <tbody>
                {subKeys.map((k) => {
                  const s = selectedSnap.by_subsystem?.[k] ?? {};
                  const a = (s.puts ?? 0) + (s.lists ?? 0);
                  const b = (s.gets ?? 0) + (s.range_gets ?? 0) + (s.heads ?? 0);
                  const cost = (a / 1000) * r.put_list_per_1k_usd + (b / 1000) * r.get_head_per_1k_usd;
                  const selected = search.subsystem === k;
                  return (
                    <tr
                      key={k}
                      className={`clickable${selected ? ' selected-row' : ''}`}
                      onClick={() =>
                        void navigate({
                          search: (prev) => ({ ...prev, subsystem: selected ? undefined : k }),
                          replace: true,
                        })
                      }
                    >
                      <td>
                        <strong>{SUBSYSTEM_LABELS[k]}</strong>
                        <div className="mut" style={{ fontSize: 11 }}>
                          ↑ {fmtBytes(s.bytes_put ?? 0)} · ↓ {fmtBytes(s.bytes_get ?? 0)}
                        </div>
                      </td>
                      <td className="num" style={{ textAlign: 'right' }}>
                        {a.toLocaleString()}
                      </td>
                      <td className="num" style={{ textAlign: 'right' }}>
                        {b.toLocaleString()}
                      </td>
                      <td className="num" style={{ textAlign: 'right' }}>
                        <strong>{fmtUsd((selectedSnap.uptime_secs ?? 0) > 0 ? cost * moScale : 0)}</strong>
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        </Panel>
      </div>

      {nodeEntries.length > 0 && (
        <Panel
          title={`Per-Node S3 Activity (${nodeEntries.length})`}
          meta="click a node to scope cost breakdown"
          actions={
            search.node !== undefined && (
              <button
                type="button"
                className="btn btn-xs"
                onClick={() =>
                  void navigate({ search: (prev) => ({ ...prev, node: undefined }), replace: true })
                }
              >
                Show Cluster Total
              </button>
            )
          }
        >
          <div className="table-wrap">
            <table>
              <thead>
                <tr>
                  <th>Node</th>
                  <th style={{ textAlign: 'right' }}>Uptime</th>
                  <th style={{ textAlign: 'right' }}>PUT/LIST</th>
                  <th style={{ textAlign: 'right' }}>GET/Range</th>
                  <th style={{ textAlign: 'right' }}>Storage</th>
                  <th style={{ textAlign: 'right' }}>Proj. / Month</th>
                </tr>
              </thead>
              <tbody>
                {nodeEntries.map(([nid, ns]) => {
                  const idNum = Number(nid);
                  const nt = ns.total ?? {};
                  const selected = search.node === idNum;
                  return (
                    <tr
                      key={nid}
                      className={`clickable${selected ? ' selected-row' : ''}`}
                      onClick={() =>
                        void navigate({
                          search: (prev) => ({ ...prev, node: selected ? undefined : idNum }),
                          replace: true,
                        })
                      }
                    >
                      <td className="mono">
                        <strong>node-{nid}</strong>
                      </td>
                      <td className="num" style={{ textAlign: 'right' }}>
                        {fmtUptime(ns.uptime_secs)}
                      </td>
                      <td className="num" style={{ textAlign: 'right' }}>
                        {((nt.puts ?? 0) + (nt.lists ?? 0)).toLocaleString()}
                      </td>
                      <td className="num" style={{ textAlign: 'right' }}>
                        {((nt.gets ?? 0) + (nt.range_gets ?? 0) + (nt.heads ?? 0)).toLocaleString()}
                      </td>
                      <td className="num" style={{ textAlign: 'right' }}>
                        {fmtBytes(ns.storage_bytes ?? 0)}
                      </td>
                      <td className="num" style={{ textAlign: 'right' }}>
                        <strong>{fmtUsd(ns.estimated_monthly_total_usd)}</strong>
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        </Panel>
      )}
    </>
  );
}
