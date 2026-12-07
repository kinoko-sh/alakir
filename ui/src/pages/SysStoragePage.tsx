import { useMemo, useState } from 'react';
import { useNavigate, useSearch } from '@tanstack/react-router';
import { useQueryClient } from '@tanstack/react-query';
import { apiFetch } from '../api/client';
import { useClusterState, useDoShards, useMetrics } from '../api/queries';
import { fmtBytes } from '../lib/format';
import { DeployWorkerModal } from '../components/ActionModals';
import { Panel, StatCard, useToast } from '../components/Primitives';
import { useTopbar } from '../components/Shell';

export function SysStoragePage() {
  const search = useSearch({ from: '/system/storage' });
  const navigate = useNavigate({ from: '/system/storage' });
  const qc = useQueryClient();
  const { toast } = useToast();
  const stateQuery = useClusterState();
  const shardsQuery = useDoShards();
  const metricsQuery = useMetrics();
  const [workerModalOpen, setWorkerModalOpen] = useState(false);

  const tab = search.tab ?? 'shards';

  const actions = useMemo(
    () => (
      <button type="button" className="btn" onClick={() => setWorkerModalOpen(true)}>
        + Deploy Wasm Worker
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
      <span>Storage &amp; Shards</span>
    </>,
    actions,
  );

  const compactShard = async (sid: number) => {
    try {
      await apiFetch('POST', `/v1/do/shards/${sid}/compact`, {});
      toast(`Compacted shard-${sid}`);
      void qc.invalidateQueries();
    } catch (e) {
      toast(e instanceof Error ? e.message : String(e));
    }
  };

  const rollbackWorker = async (name: string) => {
    try {
      await apiFetch('POST', `/v1/workers/${encodeURIComponent(name)}/rollback`, {});
      toast(`Rolled back worker ${name}`);
      void qc.invalidateQueries();
    } catch (e) {
      toast(e instanceof Error ? e.message : String(e));
    }
  };

  const delWorker = async (name: string) => {
    if (!window.confirm(`Delete worker ${name}?`)) return;
    try {
      await apiFetch('DELETE', `/v1/workers/${encodeURIComponent(name)}`);
      toast(`Deleted worker ${name}`);
      void qc.invalidateQueries();
    } catch (e) {
      toast(e instanceof Error ? e.message : String(e));
    }
  };

  const shards = shardsQuery.data ?? [];
  const workers = Object.values(stateQuery.data?.state.workers ?? {});
  const caches = metricsQuery.data?.caches;

  return (
    <>
      <div className="tabs">
        {(
          [
            ['shards', `DO Shards (${shards.length})`],
            ['caches', 'Node LRU Caches'],
            ['cas', `Workers (${workers.length})`],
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

      {tab === 'caches' ? (
        <div className="spark-grid-4">
          <StatCard
            label="CAS Disk LRU"
            delta={`${caches?.cas_disk.usage_pct ?? 0}%`}
            value={fmtBytes(caches?.cas_disk.used ?? 0)}
            sub={`cap ${fmtBytes(caches?.cas_disk.capacity ?? 0)} · ${caches?.cas_disk.entries ?? 0} blobs`}
          />
          <StatCard
            label="Mini-Neon Page Cache"
            delta={`${caches?.neon_page_cache.usage_pct ?? 0}%`}
            value={fmtBytes(caches?.neon_page_cache.used ?? 0)}
            sub={`cap ${fmtBytes(caches?.neon_page_cache.capacity ?? 0)} · ${caches?.neon_page_cache.entries ?? 0} pages`}
          />
          <StatCard
            label="Mini-Neon Layer Cache"
            delta={`${caches?.neon_layer_cache.usage_pct ?? 0}%`}
            value={`${caches?.neon_layer_cache.used ?? 0} / ${caches?.neon_layer_cache.capacity ?? 0}`}
            sub={caches?.neon_layer_cache.unit ?? 'layers'}
          />
          <StatCard
            label="DO Layer Cache"
            delta={`${caches?.do_layer_cache.usage_pct ?? 0}%`}
            value={`${caches?.do_layer_cache.used ?? 0} / ${caches?.do_layer_cache.capacity ?? 0}`}
            sub={caches?.do_layer_cache.unit ?? 'layers'}
          />
        </div>
      ) : tab === 'cas' ? (
        <Panel
          title={`Deployed Workers (${workers.length})`}
          actions={
            <button
              type="button"
              className="btn btn-xs btn-ink"
              onClick={() => setWorkerModalOpen(true)}
            >
              + Deploy Wasm
            </button>
          }
        >
          <div className="table-wrap">
            <table>
              <thead>
                <tr>
                  <th>Worker</th>
                  <th>Gen</th>
                  <th>DO Classes</th>
                  <th>CAS Digest</th>
                  <th style={{ textAlign: 'right' }}>Actions</th>
                </tr>
              </thead>
              <tbody>
                {workers.length === 0 ? (
                  <tr>
                    <td colSpan={5} className="mut">
                      No workers deployed.
                    </td>
                  </tr>
                ) : (
                  workers.map((w) => (
                    <tr key={w.name}>
                      <td className="mono">
                        <strong>{w.name}</strong>
                      </td>
                      <td className="num">gen {w.generation}</td>
                      <td className="mono">
                        {(w.spec.do_classes ?? []).map((c) => c.name).join(', ') || 'stateless'}
                      </td>
                      <td className="mono mut" style={{ fontSize: 11 }}>
                        {(w.spec.wasm_digest ?? '').slice(0, 24)}…
                      </td>
                      <td style={{ textAlign: 'right' }}>
                        <button
                          type="button"
                          className="btn btn-xs"
                          style={{ marginRight: 6 }}
                          onClick={() => void rollbackWorker(w.name)}
                        >
                          Rollback
                        </button>
                        <button
                          type="button"
                          className="btn btn-xs btn-danger"
                          onClick={() => void delWorker(w.name)}
                        >
                          Delete
                        </button>
                      </td>
                    </tr>
                  ))
                )}
              </tbody>
            </table>
          </div>
        </Panel>
      ) : (
        <Panel title={`Multi-Raft DO Storage Shards (${shards.length})`} meta="RF=3 · S3 Packed PageServer">
          <div className="table-wrap">
            <table>
              <thead>
                <tr>
                  <th>Shard</th>
                  <th>Leader</th>
                  <th>Objects</th>
                  <th>Cache Layers</th>
                  <th>S3 Packs</th>
                  <th>Pack Size</th>
                  <th style={{ textAlign: 'right' }}>Maintenance</th>
                </tr>
              </thead>
              <tbody>
                {shards.length === 0 ? (
                  <tr>
                    <td colSpan={7} className="mut">
                      No DO shards initialized yet.
                    </td>
                  </tr>
                ) : (
                  shards.map((sh) => {
                    const selected = search.shard === sh.shard_id;
                    return (
                      <tr
                        key={sh.shard_id}
                        className={`clickable${selected ? ' selected-row' : ''}`}
                        onClick={() =>
                          void navigate({
                            search: (prev) => ({
                              ...prev,
                              shard: selected ? undefined : sh.shard_id,
                            }),
                            replace: true,
                          })
                        }
                      >
                        <td className="mono">
                          <strong>shard-{sh.shard_id}</strong>
                        </td>
                        <td className="mono">{sh.leader ? `node-${sh.leader}` : '—'}</td>
                        <td className="num">
                          {sh.objects.length}{' '}
                          <span className="mut">+ {sh.hibernated_count ?? 0} S3</span>
                        </td>
                        <td className="num">
                          {sh.cached_layers} / {sh.max_cached_layers}
                        </td>
                        <td className="num">
                          {sh.pack_files ?? 0}{' '}
                          <span className="mut">({sh.packed_layers ?? 0} layers)</span>
                        </td>
                        <td className="num">{fmtBytes(sh.pack_bytes ?? 0)}</td>
                        <td style={{ textAlign: 'right' }} onClick={(e) => e.stopPropagation()}>
                          <button
                            type="button"
                            className="btn btn-xs"
                            onClick={() => void compactShard(sh.shard_id)}
                          >
                            Compact
                          </button>
                        </td>
                      </tr>
                    );
                  })
                )}
              </tbody>
            </table>
          </div>
        </Panel>
      )}

      {workerModalOpen && <DeployWorkerModal onClose={() => setWorkerModalOpen(false)} />}
    </>
  );
}
