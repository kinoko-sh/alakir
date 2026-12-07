import { useMemo, useState } from 'react';
import { Link, useNavigate, useParams, useSearch } from '@tanstack/react-router';
import { useQuery, useQueryClient } from '@tanstack/react-query';
import { apiFetch } from '../api/client';
import type { CiRunState, FuzzReport, NixCachePubkeyResponse } from '../api/generated';
import { queryKeys, useCiRepos } from '../api/queries';
import { FuzzReportView } from '../components/FuzzReportView';
import {
  analyzeCiDag,
  ciKindInfo,
  ciStatusTone,
  pickDefaultCiNode,
  sortCiReposDesc,
  sortCiRunsDesc,
} from '../lib/ciDag';
import { buildMockCiFuzzRun, MOCK_FUZZ_FAIL_REPORT, MOCK_FUZZ_PASS_REPORT } from '../lib/fuzzMock';
import { fmtDurationMs, fmtRelMs } from '../lib/format';
import { Badge, CodeBlock, EmptyState, Modal, Panel, StatCard, useToast } from '../components/Primitives';
import { useTopbar } from '../components/Shell';

function splitRepo(repo: string): [string, string] {
  const i = repo.indexOf('/');
  return i >= 0 ? [repo.slice(0, i), repo.slice(i + 1)] : ['default', repo];
}

function TriggerCiModal({
  defaultRepo,
  onClose,
}: {
  defaultRepo: string;
  onClose: () => void;
}) {
  const navigate = useNavigate();
  const qc = useQueryClient();
  const { toast } = useToast();
  const [repo, setRepo] = useState(defaultRepo);
  const [flakeRef, setFlakeRef] = useState(defaultRepo ? `github:${defaultRepo}` : '');
  const [attrs, setAttrs] = useState('');
  const [noCache, setNoCache] = useState(false);
  const [busy, setBusy] = useState(false);

  const submit = async () => {
    const r = repo.trim();
    const f = flakeRef.trim();
    if (!r || !f) return toast('Enter repo and flake ref');
    setBusy(true);
    try {
      const run = await apiFetch<CiRunState>('POST', '/v1/ci/runs', {
        repo: r,
        flake_ref: f,
        attrs: attrs
          .split(/[,\s]+/)
          .map((s) => s.trim())
          .filter(Boolean),
        effects: [],
        trigger: 'ui',
        no_cache: noCache,
      });
      toast(`Triggered CI run ${run.run_id}`);
      void qc.invalidateQueries({ queryKey: queryKeys.ciRepos });
      onClose();
      const [owner, name] = splitRepo(run.repo);
      void navigate({
        to: '/system/ci/$owner/$repo/runs/$runId',
        params: { owner, repo: name, runId: run.run_id },
      });
    } catch (e) {
      toast(e instanceof Error ? e.message : String(e));
    } finally {
      setBusy(false);
    }
  };

  return (
    <Modal
      title="Trigger Nix CI Pipeline Run"
      onClose={onClose}
      footer={
        <>
          <button type="button" className="btn" onClick={onClose}>
            Cancel
          </button>
          <button type="button" className="btn btn-ink" disabled={busy} onClick={() => void submit()}>
            {busy ? 'Starting…' : 'Trigger Run'}
          </button>
        </>
      }
    >
      <div className="field">
        <label htmlFor="ci-repo">Repository (owner/repo)</label>
        <input id="ci-repo" type="text" value={repo} onChange={(e) => setRepo(e.target.value)} />
      </div>
      <div className="field">
        <label htmlFor="ci-flake">Flake Ref</label>
        <input
          id="ci-flake"
          type="text"
          placeholder="github:owner/repo/main"
          value={flakeRef}
          onChange={(e) => setFlakeRef(e.target.value)}
        />
      </div>
      <div className="field">
        <label htmlFor="ci-attrs">Flake Attrs (optional, space/comma separated)</label>
        <input
          id="ci-attrs"
          type="text"
          placeholder="Leave blank for all checks"
          value={attrs}
          onChange={(e) => setAttrs(e.target.value)}
        />
      </div>
      <label style={{ display: 'flex', alignItems: 'center', gap: 8, fontSize: 12.5 }}>
        <input
          type="checkbox"
          checked={noCache}
          onChange={(e) => setNoCache(e.target.checked)}
        />
        Bypass Nix binary cache (`no_cache`)
      </label>
    </Modal>
  );
}

export function SysCiPage() {
  const search = useSearch({ from: '/system/ci' });
  const navigate = useNavigate({ from: '/system/ci' });
  const { copy } = useToast();
  const reposQuery = useCiRepos();
  const pubkeyQuery = useQuery({
    queryKey: queryKeys.ciPubkey,
    queryFn: ({ signal }) =>
      apiFetch<NixCachePubkeyResponse>('GET', '/nix-cache/pubkey', undefined, signal),
    staleTime: 60_000,
  });
  const [triggerOpen, setTriggerOpen] = useState(false);

  const repos = useMemo(() => sortCiReposDesc(reposQuery.data ?? []), [reposQuery.data]);
  const selectedRepo = useMemo(() => {
    if (search.repo) {
      const found = repos.find((r) => r.repo === search.repo);
      if (found) return found;
    }
    return repos[0] ?? null;
  }, [repos, search.repo]);

  const actions = useMemo(
    () => (
      <>
        <button type="button" className="btn" onClick={() => void reposQuery.refetch()}>
          Refresh
        </button>
        {pubkeyQuery.data?.public_key && (
          <button
            type="button"
            className="btn"
            onClick={() => copy(pubkeyQuery.data!.public_key, 'Nix cache pubkey')}
          >
            Copy Cache Key
          </button>
        )}
        <Link to="/system/ci/fuzz-mock" className="btn">
          Fuzz UI Preview
        </Link>
        <button type="button" className="btn btn-ink" onClick={() => setTriggerOpen(true)}>
          + Trigger Run
        </button>
      </>
    ),
    [copy, pubkeyQuery.data, reposQuery],
  );
  useTopbar(
    <>
      <span className="mut" style={{ fontWeight: 500 }}>
        System
      </span>
      <span className="sep">/</span>
      <span>CI Pipelines</span>
    </>,
    actions,
  );

  const runs = useMemo(
    () => sortCiRunsDesc(selectedRepo?.recent_runs ?? []),
    [selectedRepo?.recent_runs],
  );

  return (
    <>
      <div className="spark-grid-4">
        <StatCard label="Repositories" delta="nix" value={repos.length} sub="tracked in _ci DOs" />
        <StatCard
          label="Recent Runs"
          value={runs.length}
          sub={selectedRepo ? selectedRepo.repo : 'none yet'}
        />
        <StatCard
          label="Passed"
          deltaTone="ok"
          value={runs.filter((r) => r.status === 'Passed').length}
          sub="green builds"
        />
        <StatCard
          label="Nix Cache"
          delta="Ed25519"
          deltaTone="ok"
          value={pubkeyQuery.data ? 'Ready' : '—'}
          sub={pubkeyQuery.data?.key_name ?? '/nix-cache'}
        />
      </div>

      {repos.length > 1 && (
        <div className="tabs">
          {repos.map((r) => (
            <button
              key={r.repo}
              type="button"
              className={`tab${selectedRepo?.repo === r.repo ? ' active' : ''}`}
              onClick={() =>
                void navigate({ search: { repo: r.repo }, replace: true })
              }
            >
              {r.repo}
              <span className="cnt">{r.recent_runs.length}</span>
            </button>
          ))}
        </div>
      )}

      {!selectedRepo ? (
        <EmptyState>
          No CI runs recorded yet. Click <b>+ Trigger Run</b> or connect a GitHub webhook to{' '}
          <code>/v1/ci/webhooks/github</code>.
        </EmptyState>
      ) : (
        <Panel title={`Recent Runs · ${selectedRepo.repo}`} meta="click any run to open DAG & waterfall">
          <div className="table-wrap">
            <table>
              <thead>
                <tr>
                  <th>Run</th>
                  <th>Status</th>
                  <th>Ref / Commit</th>
                  <th>Nodes</th>
                  <th>Started</th>
                  <th style={{ textAlign: 'right' }}>Inspect</th>
                </tr>
              </thead>
              <tbody>
                {runs.length === 0 ? (
                  <tr>
                    <td colSpan={6} className="mut">
                      No runs yet for {selectedRepo.repo}.
                    </td>
                  </tr>
                ) : (
                  runs.map((r) => {
                    const [owner, name] = splitRepo(selectedRepo.repo);
                    return (
                      <tr
                        key={r.run_id}
                        className="clickable"
                        onClick={() =>
                          void navigate({
                            to: '/system/ci/$owner/$repo/runs/$runId',
                            params: { owner, repo: name, runId: r.run_id },
                          })
                        }
                      >
                        <td className="mono">
                          <strong>{r.run_id}</strong>
                        </td>
                        <td>
                          <Badge tone={ciStatusTone(r.status)}>{r.status.toUpperCase()}</Badge>
                        </td>
                        <td className="mono">
                          {r.git_ref ?? '—'}{' '}
                          <span className="mut">{r.git_rev ? r.git_rev.slice(0, 8) : ''}</span>
                        </td>
                        <td className="num">
                          {r.passed_nodes}/{r.total_nodes}
                          {r.cached_nodes > 0 ? ` (${r.cached_nodes} cached)` : ''}
                        </td>
                        <td className="mono mut">{fmtRelMs(r.created_at_ms)}</td>
                        <td style={{ textAlign: 'right' }}>
                          <span className="mono" style={{ color: 'var(--accent)', fontSize: 12 }}>
                            DAG →
                          </span>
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

      {triggerOpen && (
        <TriggerCiModal
          defaultRepo={selectedRepo?.repo ?? ''}
          onClose={() => setTriggerOpen(false)}
        />
      )}
    </>
  );
}

export function SysCiRunPage() {
  const { owner, repo, runId } = useParams({ from: '/system/ci/$owner/$repo/runs/$runId' });
  const search = useSearch({ from: '/system/ci/$owner/$repo/runs/$runId' });
  const navigate = useNavigate({ from: '/system/ci/$owner/$repo/runs/$runId' });
  const qc = useQueryClient();
  const { toast } = useToast();

  const tab = search.tab ?? 'dag';

  const runQuery = useQuery({
    queryKey: queryKeys.ciRun(owner, repo, runId),
    queryFn: ({ signal }) =>
      apiFetch<CiRunState>(
        'GET',
        `/v1/ci/runs/${encodeURIComponent(owner)}/${encodeURIComponent(repo)}/${encodeURIComponent(runId)}`,
        undefined,
        signal,
      ),
    refetchInterval: (q) => {
      const st = q.state.data?.status;
      return !st || st === 'Running' || st === 'Evaluating' ? 2000 : false;
    },
    refetchIntervalInBackground: false,
  });

  const run = runQuery.data;
  const dag = useMemo(() => (run ? analyzeCiDag(run) : null), [run]);
  const selectedNodeId = search.node ?? (run ? pickDefaultCiNode(run) : null);
  const selectedNode = selectedNodeId && run ? run.nodes[selectedNodeId] : null;
  const selectedFuzzKind =
    selectedNode && 'Fuzz' in selectedNode.kind ? selectedNode.kind.Fuzz : null;

  const fuzzReportQuery = useQuery({
    queryKey: ['ci', 'fuzz', owner, repo, runId, selectedNodeId],
    enabled: !!selectedNodeId && !!selectedFuzzKind?.report_digest,
    queryFn: ({ signal }) =>
      apiFetch<FuzzReport>(
        'GET',
        `/v1/ci/runs/${encodeURIComponent(owner)}/${encodeURIComponent(repo)}/${encodeURIComponent(runId)}/fuzz/${encodeURIComponent(selectedNodeId!)}`,
        undefined,
        signal,
      ),
  });

  const logQuery = useQuery({
    queryKey: ['ci', 'log', owner, repo, runId, selectedNodeId],
    enabled: !!selectedNodeId && (selectedNodeId === 'eval' ? !!run?.eval_log_digest : !!selectedNode?.log_digest),
    queryFn: ({ signal }) =>
      apiFetch<string>(
        'GET',
        `/v1/ci/runs/${encodeURIComponent(owner)}/${encodeURIComponent(repo)}/${encodeURIComponent(runId)}/logs/${encodeURIComponent(selectedNodeId!)}`,
        undefined,
        signal,
      ),
  });

  const invalidateNodes = async (nodeIds: string[], all: boolean) => {
    try {
      await apiFetch(
        'POST',
        `/v1/ci/runs/${encodeURIComponent(owner)}/${encodeURIComponent(repo)}/${encodeURIComponent(runId)}/invalidate`,
        { node_ids: nodeIds, all },
      );
      toast(all ? 'Invalidated & re-ran pipeline' : `Invalidated ${nodeIds.join(', ')}`);
      void qc.invalidateQueries({ queryKey: queryKeys.ciRun(owner, repo, runId) });
    } catch (e) {
      toast(e instanceof Error ? e.message : String(e));
    }
  };

  const cancelRun = async () => {
    try {
      await apiFetch(
        'POST',
        `/v1/ci/runs/${encodeURIComponent(owner)}/${encodeURIComponent(repo)}/${encodeURIComponent(runId)}/cancel`,
        {},
      );
      toast('Cancelled CI run');
      void qc.invalidateQueries({ queryKey: queryKeys.ciRun(owner, repo, runId) });
    } catch (e) {
      toast(e instanceof Error ? e.message : String(e));
    }
  };

  const actions = useMemo(
    () => (
      <>
        <button type="button" className="btn" onClick={() => void runQuery.refetch()}>
          Refresh
        </button>
        {run && (run.status === 'Running' || run.status === 'Evaluating') && (
          <button type="button" className="btn btn-danger" onClick={() => void cancelRun()}>
            Cancel Run
          </button>
        )}
        <button
          type="button"
          className="btn btn-ink"
          onClick={() => void invalidateNodes([], true)}
        >
          Re-run All
        </button>
      </>
    ),
    [run, runQuery],
  );
  useTopbar(
    <>
      <span className="mut" style={{ fontWeight: 500 }}>
        System
      </span>
      <span className="sep">/</span>
      <Link to="/system/ci" search={{ repo: `${owner}/${repo}` }}>
        CI Pipelines
      </Link>
      <span className="sep">/</span>
      <span>
        {owner}/{repo} #{runId}
      </span>
    </>,
    actions,
  );

  if (!run || !dag) {
    return (
      <EmptyState>
        {runQuery.isLoading
          ? 'Loading CI run…'
          : runQuery.error instanceof Error
            ? runQuery.error.message
            : 'CI run not found.'}
      </EmptyState>
    );
  }

  // Group DAG nodes into topological columns for SVG layout.
  const colGroups = new Map<number, typeof dag.nodes>();
  for (const n of dag.nodes) {
    const c = dag.col.get(n.id) ?? 0;
    const list = colGroups.get(c) ?? [];
    list.push(n);
    colGroups.set(c, list);
  }
  const cols = [...colGroups.keys()].sort((a, b) => a - b);
  const nodeW = 190;
  const nodeH = 54;
  const colGap = 56;
  const rowGap = 14;
  const padX = 20;
  const padY = 38;
  const pos = new Map<string, { x: number; y: number }>();
  let maxRows = 1;
  cols.forEach((c, ci) => {
    const list = (colGroups.get(c) ?? []).sort((a, b) => a.label.localeCompare(b.label));
    maxRows = Math.max(maxRows, list.length);
    list.forEach((n, ri) => {
      pos.set(n.id, { x: padX + ci * (nodeW + colGap), y: padY + ri * (nodeH + rowGap) });
    });
  });
  const svgW = Math.max(600, padX * 2 + cols.length * (nodeW + colGap));
  const svgH = Math.max(200, padY + maxRows * (nodeH + rowGap) + 20);

  const selectNode = (nid: string) =>
    void navigate({ search: (prev) => ({ ...prev, node: nid }), replace: true });

  return (
    <>
      <div className="spark-grid-4">
        <StatCard
          label="Status"
          delta={run.trigger ?? 'ci'}
          value={run.status}
          sub={`${run.git_ref ?? ''} ${run.git_rev ? run.git_rev.slice(0, 8) : ''}`}
        />
        <StatCard
          label="Nodes"
          delta={`${dag.counts.Cached} cached`}
          deltaTone="ok"
          value={`${dag.counts.Passed + dag.counts.Cached} / ${dag.counts.total}`}
          sub={`${dag.counts.Running} running · ${dag.counts.Failed} failed`}
        />
        <StatCard label="Wall Time" value={fmtDurationMs(dag.wallMs)} sub={`critical path ${fmtDurationMs(dag.critMs)}`} />
        <StatCard
          label="Fuzz & Effects"
          value={`${dag.counts.fuzz} / ${dag.counts.effects}`}
          sub="model fuzzers · post-build deploys"
        />
      </div>

      <div className="tabs">
        {(
          [
            ['dag', 'Nix DAG'],
            ['waterfall', 'Waterfall'],
            ...(dag.counts.fuzz > 0 ? ([['fuzz', 'Fuzz Report']] as const) : []),
            ['logs', 'Node Logs'],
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

      {tab === 'fuzz' ? (
        fuzzReportQuery.data ? (
          <FuzzReportView
            report={fuzzReportQuery.data}
            wasmHint={selectedFuzzKind?.wasm_rel_path ?? selectedFuzzKind?.wasm_source ?? 'app.wasm'}
          />
        ) : (
          <EmptyState>
            {fuzzReportQuery.isLoading
              ? 'Loading CAS FuzzReport…'
              : selectedFuzzKind
                ? 'No FuzzReport artifact recorded yet for this node.'
                : 'Select a FUZZ node in the DAG to inspect its FuzzReport.'}
          </EmptyState>
        )
      ) : (
      <div className="ci-split">
        {tab === 'waterfall' ? (
          <Panel title="Execution Waterfall" meta={`wall ${fmtDurationMs(dag.wallMs)}`}>
            <div style={{ padding: '10px 14px 14px' }}>
              <div className="ci-wf-axis">
                <span>Node</span>
                <div className="axis-ticks">
                  <span>0s</span>
                  <span>{fmtDurationMs(dag.wallMs / 2)}</span>
                  <span>{fmtDurationMs(dag.wallMs)}</span>
                </div>
                <span style={{ textAlign: 'right' }}>Dur</span>
              </div>
              {dag.nodes.map((n) => {
                const tm = dag.timing.get(n.id);
                const left = tm?.startOff != null ? (tm.startOff / dag.wallMs) * 100 : 0;
                const width = tm?.durMs != null ? Math.max(2, (tm.durMs / dag.wallMs) * 100) : 2;
                return (
                  <div
                    key={n.id}
                    className={`ci-wf-row${selectedNodeId === n.id ? ' selected' : ''}`}
                    onClick={() => selectNode(n.id)}
                  >
                    <div className="mono" style={{ fontSize: 11.5, overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap' }}>
                      <strong>{n.label}</strong>
                    </div>
                    <div className="ci-wf-track">
                      <div
                        className={`ci-wf-bar st-${n.status}`}
                        style={{ left: `${left}%`, width: `${width}%` }}
                      >
                        {n.status}
                      </div>
                    </div>
                    <div className="g-dur">{tm?.durMs != null ? fmtDurationMs(tm.durMs) : '—'}</div>
                  </div>
                );
              })}
            </div>
          </Panel>
        ) : tab === 'logs' ? (
          <Panel
            title={`Logs · ${selectedNode?.label ?? selectedNodeId ?? 'none'}`}
            meta={selectedNode ? selectedNode.status : ''}
          >
            <div className="panel-body">
              <pre className="ci-log-box">
                {logQuery.isLoading
                  ? 'Fetching CAS log…'
                  : logQuery.data
                    ? logQuery.data
                    : 'No log artifact recorded for this node.'}
              </pre>
            </div>
          </Panel>
        ) : (
          <Panel title="Nix Derivation DAG" meta="click any node to deep-link inspector & logs">
            <div className="ci-dag-wrap">
              <svg width={svgW} height={svgH} style={{ display: 'block' }}>
                {cols.map((c, ci) => (
                  <text
                    key={c}
                    x={padX + ci * (nodeW + colGap)}
                    y={22}
                    fill="#6c7c8c"
                    fontFamily="ui-monospace, Menlo, monospace"
                    fontSize="10"
                    fontWeight="700"
                  >
                    {dag.stageTitle(c)}
                  </text>
                ))}
                {dag.nodes.flatMap((n) =>
                  (n.deps ?? []).map((dep) => {
                    const from = pos.get(dep);
                    const to = pos.get(n.id);
                    if (!from || !to) return null;
                    const x1 = from.x + nodeW;
                    const y1 = from.y + nodeH / 2;
                    const x2 = to.x;
                    const y2 = to.y + nodeH / 2;
                    const mx = (x1 + x2) / 2;
                    const isCrit = dag.critEdges.has(`${dep}->${n.id}`);
                    return (
                      <path
                        key={`${dep}->${n.id}`}
                        d={`M ${x1} ${y1} C ${mx} ${y1}, ${mx} ${y2}, ${x2} ${y2}`}
                        fill="none"
                        stroke={isCrit ? '#c25e00' : '#b9b4a6'}
                        strokeWidth={isCrit ? 2.2 : 1.3}
                      />
                    );
                  }),
                )}
                {dag.nodes.map((n) => {
                  const p = pos.get(n.id)!;
                  const info = ciKindInfo(n);
                  const tm = dag.timing.get(n.id);
                  const isSel = selectedNodeId === n.id;
                  const stripe =
                    n.status === 'Passed'
                      ? '#157a3c'
                      : n.status === 'Cached'
                        ? '#0f766e'
                        : n.status === 'Failed'
                          ? '#b42318'
                          : n.status === 'Running'
                            ? '#1b4fd8'
                            : '#9a9384';
                  return (
                    <g
                      key={n.id}
                      className={`ci-dag-node${isSel ? ' selected' : ''}`}
                      transform={`translate(${p.x},${p.y})`}
                      onClick={() => selectNode(n.id)}
                    >
                      <rect
                        className="n-card"
                        width={nodeW}
                        height={nodeH}
                        rx={3}
                        fill="#fdfcfa"
                        stroke={isSel ? '#10263a' : '#d8d4c8'}
                        strokeWidth={isSel ? 2 : 1.2}
                      />
                      <rect width={4} height={nodeH} rx={1} fill={stripe} />
                      <text x={12} y={17} fill="#6c7c8c" fontFamily="ui-monospace, Menlo, monospace" fontSize="9">
                        {info.short} · {n.status.toUpperCase()}
                      </text>
                      <text x={12} y={34} fill="#10263a" fontSize="11.5" fontWeight="700">
                        {n.label.length > 22 ? `${n.label.slice(0, 21)}…` : n.label}
                      </text>
                      <text x={12} y={47} fill="#6c7c8c" fontFamily="ui-monospace, Menlo, monospace" fontSize="9.5">
                        {tm?.durMs != null ? fmtDurationMs(tm.durMs) : n.worker_node ? `node-${n.worker_node}` : '—'}
                      </text>
                    </g>
                  );
                })}
              </svg>
            </div>
          </Panel>
        )}

        <Panel
          title={selectedNode ? selectedNode.label : 'Node Inspector'}
          actions={
            selectedNode && (
              <button
                type="button"
                className="btn btn-xs"
                onClick={() => void invalidateNodes([selectedNode.id], false)}
              >
                Re-run Node
              </button>
            )
          }
        >
          <div className="panel-body">
            {selectedNode ? (
              <>
                <div className="kv-row">
                  <span className="kv-k">Status</span>
                  <span className="kv-v">
                    <Badge tone={ciStatusTone(selectedNode.status)}>{selectedNode.status}</Badge>
                  </span>
                </div>
                <div className="kv-row">
                  <span className="kv-k">Node ID</span>
                  <span className="kv-v">{selectedNode.id}</span>
                </div>
                <div className="kv-row">
                  <span className="kv-k">Runner</span>
                  <span className="kv-v">
                    {selectedNode.worker_node ? `node-${selectedNode.worker_node}` : '—'}
                  </span>
                </div>
                <div className="kv-row">
                  <span className="kv-k">Duration</span>
                  <span className="kv-v">
                    {dag.timing.get(selectedNode.id)?.durMs != null
                      ? fmtDurationMs(dag.timing.get(selectedNode.id)!.durMs)
                      : '—'}
                  </span>
                </div>
                {selectedNode.error && (
                  <div style={{ marginTop: 10 }}>
                    <CodeBlock>{selectedNode.error}</CodeBlock>
                  </div>
                )}
                {tab !== 'logs' && (
                  <div style={{ marginTop: 12 }}>
                    <div className="mono mut" style={{ fontSize: 10.5, marginBottom: 4 }}>
                      BUILD LOG
                    </div>
                    <pre className="ci-log-box">
                      {logQuery.isLoading
                        ? 'Loading log…'
                        : logQuery.data || 'No log captured yet.'}
                    </pre>
                  </div>
                )}
                {selectedFuzzKind && (
                  <div style={{ marginTop: 12 }}>
                    <button
                      type="button"
                      className="btn btn-ink"
                      style={{ width: '100%' }}
                      onClick={() =>
                        void navigate({
                          search: (prev) => ({ ...prev, tab: 'fuzz', node: selectedNode.id }),
                          replace: true,
                        })
                      }
                    >
                      Open Fuzz Report Inspector →
                    </button>
                  </div>
                )}
              </>
            ) : (
              <div className="mut">Select a node in the DAG or waterfall to inspect.</div>
            )}
          </div>
        </Panel>
      </div>
      )}
    </>
  );
}

export function SysCiFuzzMockPage() {
  const [variant, setVariant] = useState<'fail' | 'pass'>('fail');
  const run = useMemo(() => buildMockCiFuzzRun(variant), [variant]);
  const dag = useMemo(() => analyzeCiDag(run), [run]);
  const report = variant === 'fail' ? MOCK_FUZZ_FAIL_REPORT : MOCK_FUZZ_PASS_REPORT;

  const actions = useMemo(
    () => (
      <div style={{ display: 'flex', gap: 6 }}>
        <button
          type="button"
          className={`btn${variant === 'fail' ? ' btn-ink' : ''}`}
          onClick={() => setVariant('fail')}
        >
          Failing Counterexample
        </button>
        <button
          type="button"
          className={`btn${variant === 'pass' ? ' btn-ink' : ''}`}
          onClick={() => setVariant('pass')}
        >
          Passing Run
        </button>
      </div>
    ),
    [variant],
  );

  useTopbar(
    <>
      <span className="mut" style={{ fontWeight: 500 }}>
        System
      </span>
      <span className="sep">/</span>
      <Link to="/system/ci">CI Pipelines</Link>
      <span className="sep">/</span>
      <span>Fuzz Stage UI Preview</span>
    </>,
    actions,
  );

  const colGroups = new Map<number, typeof dag.nodes>();
  for (const n of dag.nodes) {
    const c = dag.col.get(n.id) ?? 0;
    const list = colGroups.get(c) ?? [];
    list.push(n);
    colGroups.set(c, list);
  }
  const cols = [...colGroups.keys()].sort((a, b) => a - b);
  const nodeW = 190;
  const nodeH = 54;
  const colGap = 52;
  const rowGap = 14;
  const padX = 20;
  const padY = 38;
  const pos = new Map<string, { x: number; y: number }>();
  let maxRows = 1;
  cols.forEach((c, ci) => {
    const list = (colGroups.get(c) ?? []).sort((a, b) => a.label.localeCompare(b.label));
    maxRows = Math.max(maxRows, list.length);
    list.forEach((n, ri) => {
      pos.set(n.id, { x: padX + ci * (nodeW + colGap), y: padY + ri * (nodeH + rowGap) });
    });
  });
  const svgW = Math.max(600, padX * 2 + cols.length * (nodeW + colGap));
  const svgH = Math.max(180, padY + maxRows * (nodeH + rowGap) + 18);

  return (
    <div className="fuzz-stack">
      <Panel
        title={`Mock CI Pipeline · ${run.repo} #${run.run_id}`}
        meta="FUZZ STAGE gates CD EFFECTS using O(1) CoW Mini-Neon + DO + Streams sim"
      >
        <div className="ci-dag-wrap">
          <svg width={svgW} height={svgH} style={{ display: 'block' }}>
            {cols.map((c, ci) => (
              <text
                key={c}
                x={padX + ci * (nodeW + colGap)}
                y={22}
                fill="#6c7c8c"
                fontFamily="ui-monospace, Menlo, monospace"
                fontSize="10"
                fontWeight="700"
              >
                {dag.stageTitle(c)}
              </text>
            ))}
            {dag.nodes.flatMap((n) =>
              (n.deps ?? []).map((dep) => {
                const from = pos.get(dep);
                const to = pos.get(n.id);
                if (!from || !to) return null;
                const x1 = from.x + nodeW;
                const y1 = from.y + nodeH / 2;
                const x2 = to.x;
                const y2 = to.y + nodeH / 2;
                const mx = (x1 + x2) / 2;
                return (
                  <path
                    key={`${dep}->${n.id}`}
                    d={`M ${x1} ${y1} C ${mx} ${y1}, ${mx} ${y2}, ${x2} ${y2}`}
                    fill="none"
                    stroke="#b9b4a6"
                    strokeWidth={1.4}
                  />
                );
              }),
            )}
            {dag.nodes.map((n) => {
              const p = pos.get(n.id)!;
              const info = ciKindInfo(n);
              const isFuzz = info.type === 'fuzz';
              const stripe =
                n.status === 'Passed'
                  ? '#157a3c'
                  : n.status === 'Cached'
                    ? '#0f766e'
                    : n.status === 'Failed'
                      ? '#b42318'
                      : '#9a9384';
              return (
                <g key={n.id} transform={`translate(${p.x},${p.y})`}>
                  <rect
                    width={nodeW}
                    height={nodeH}
                    rx={3}
                    fill="#fdfcfa"
                    stroke={isFuzz ? '#10263a' : '#d8d4c8'}
                    strokeWidth={isFuzz ? 2 : 1.2}
                  />
                  <rect width={4} height={nodeH} rx={1} fill={stripe} />
                  <text x={12} y={17} fill="#6c7c8c" fontFamily="ui-monospace, Menlo, monospace" fontSize="9">
                    {info.short} · {n.status.toUpperCase()}
                  </text>
                  <text x={12} y={34} fill="#10263a" fontSize="11.5" fontWeight="700">
                    {n.label.length > 22 ? `${n.label.slice(0, 21)}…` : n.label}
                  </text>
                  <text x={12} y={47} fill="#6c7c8c" fontFamily="ui-monospace, Menlo, monospace" fontSize="9.5">
                    {isFuzz ? `seed ${report.seed}` : n.worker_node ? `node-${n.worker_node}` : 'gated'}
                  </text>
                </g>
              );
            })}
          </svg>
        </div>
      </Panel>

      <FuzzReportView report={report} wasmHint="lib/ledger.wasm" />
    </div>
  );
}
