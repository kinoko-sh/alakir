import { useMemo, useState } from 'react';
import { useNavigate, useSearch } from '@tanstack/react-router';
import { useQueryClient } from '@tanstack/react-query';
import { apiFetch } from '../api/client';
import { useClusterState } from '../api/queries';
import { decodeBytesUtf8, fmtRelMs } from '../lib/format';
import { PutKvModal } from '../components/ActionModals';
import { CodeBlock, Panel, useToast } from '../components/Primitives';
import { useTopbar } from '../components/Shell';

export function SysKvPage() {
  const search = useSearch({ from: '/system/kv' });
  const navigate = useNavigate({ from: '/system/kv' });
  const qc = useQueryClient();
  const { toast } = useToast();
  const stateQuery = useClusterState();
  const [putOpen, setPutOpen] = useState(false);

  const tab = search.tab ?? 'kv';
  const prefix = search.prefix ?? '';

  const actions = useMemo(
    () => (
      <button type="button" className="btn btn-ink" onClick={() => setPutOpen(true)}>
        + Put Key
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
      <span>KV &amp; Leases</span>
    </>,
    actions,
  );

  const delKv = async (key: string, version: number) => {
    try {
      await apiFetch(
        'DELETE',
        `/v1/kv/${key.replace(/^\/+/, '')}?expected_version=${version}`,
      );
      toast(`Deleted ${key}`);
      void qc.invalidateQueries();
    } catch (e) {
      toast(e instanceof Error ? e.message : String(e));
    }
  };

  const kvEntries = Object.entries(stateQuery.data?.state.kv ?? {})
    .filter(([k]) => !prefix || k.toLowerCase().includes(prefix.toLowerCase()))
    .sort(([a], [b]) => a.localeCompare(b));
  const leases = Object.values(stateQuery.data?.state.leases ?? {}).sort((a, b) =>
    a.name.localeCompare(b.name),
  );
  const selectedKv = search.key ? stateQuery.data?.state.kv?.[search.key] : undefined;

  return (
    <>
      <div className="tabs">
        <button
          type="button"
          className={`tab${tab === 'kv' ? ' active' : ''}`}
          onClick={() => void navigate({ search: (prev) => ({ ...prev, tab: 'kv' }), replace: true })}
        >
          CAS-KV <span className="cnt">{kvEntries.length}</span>
        </button>
        <button
          type="button"
          className={`tab${tab === 'leases' ? ' active' : ''}`}
          onClick={() =>
            void navigate({ search: (prev) => ({ ...prev, tab: 'leases' }), replace: true })
          }
        >
          Active Leases <span className="cnt">{leases.length}</span>
        </button>
      </div>

      {tab === 'leases' ? (
        <Panel title="Active Chubby Leases" meta="strictly monotonic fencing tokens">
          <div className="table-wrap">
            <table>
              <thead>
                <tr>
                  <th>Lease</th>
                  <th>Holder</th>
                  <th className="num">Fence Token</th>
                  <th className="num">TTL</th>
                  <th>Expires</th>
                </tr>
              </thead>
              <tbody>
                {leases.length === 0 ? (
                  <tr>
                    <td colSpan={5} className="mut">
                      No active leases.
                    </td>
                  </tr>
                ) : (
                  leases.map((l) => {
                    const selected = search.lease === l.name;
                    return (
                      <tr
                        key={l.name}
                        className={`clickable${selected ? ' selected-row' : ''}`}
                        onClick={() =>
                          void navigate({
                            search: (prev) => ({ ...prev, lease: selected ? undefined : l.name }),
                            replace: true,
                          })
                        }
                      >
                        <td className="mono">
                          <strong>{l.name}</strong>
                        </td>
                        <td className="mono">{l.holder}</td>
                        <td className="num">{l.fence_token}</td>
                        <td className="num">{l.ttl_ms}ms</td>
                        <td className="mono mut">{fmtRelMs(l.expires_at_ms)}</td>
                      </tr>
                    );
                  })
                )}
              </tbody>
            </table>
          </div>
        </Panel>
      ) : (
        <div className="detail-split">
          <Panel>
            <div className="toolbar">
              <div className="toolbar-left">
                <input
                  type="text"
                  className="search-input"
                  placeholder="Filter KV keys…"
                  value={prefix}
                  onChange={(e) => {
                    const v = e.target.value;
                    void navigate({
                      search: (prev) => ({ ...prev, prefix: v || undefined }),
                      replace: true,
                    });
                  }}
                />
              </div>
              <div className="toolbar-right">
                <button type="button" className="btn btn-xs btn-ink" onClick={() => setPutOpen(true)}>
                  + Put Key
                </button>
              </div>
            </div>
            <div className="table-wrap">
              <table>
                <thead>
                  <tr>
                    <th>Key</th>
                    <th>Ver</th>
                    <th>Preview</th>
                    <th style={{ textAlign: 'right' }}>Del</th>
                  </tr>
                </thead>
                <tbody>
                  {kvEntries.length === 0 ? (
                    <tr>
                      <td colSpan={4} className="mut">
                        No KV entries.
                      </td>
                    </tr>
                  ) : (
                    kvEntries.map(([k, entry]) => {
                      const valStr = decodeBytesUtf8(entry.value);
                      const selected = search.key === k;
                      return (
                        <tr
                          key={k}
                          className={`clickable${selected ? ' selected-row' : ''}`}
                          onClick={() =>
                            void navigate({
                              search: (prev) => ({ ...prev, key: selected ? undefined : k }),
                              replace: true,
                            })
                          }
                        >
                          <td className="mono">
                            <strong>{k}</strong>
                          </td>
                          <td className="num">v{entry.version}</td>
                          <td className="mono" style={{ fontSize: 11.5 }}>
                            {valStr.slice(0, 72)}
                          </td>
                          <td style={{ textAlign: 'right' }} onClick={(e) => e.stopPropagation()}>
                            <button
                              type="button"
                              className="btn btn-xs btn-danger"
                              onClick={() => void delKv(k, entry.version)}
                            >
                              ×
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

          <Panel title={search.key ? `Key · ${search.key}` : 'KV Inspector'}>
            <div className="panel-body">
              {search.key && selectedKv ? (
                <>
                  <div className="kv-row">
                    <span className="kv-k">Version</span>
                    <span className="kv-v">v{selectedKv.version}</span>
                  </div>
                  <div className="kv-row">
                    <span className="kv-k">Updated</span>
                    <span className="kv-v">{fmtRelMs(selectedKv.updated_at_ms)}</span>
                  </div>
                  <div style={{ marginTop: 10 }}>
                    <CodeBlock>{decodeBytesUtf8(selectedKv.value)}</CodeBlock>
                  </div>
                </>
              ) : (
                <div className="mut">Click a key to inspect its full value and deep-link.</div>
              )}
            </div>
          </Panel>
        </div>
      )}

      {putOpen && <PutKvModal defaultKey={search.key ?? ''} onClose={() => setPutOpen(false)} />}
    </>
  );
}
