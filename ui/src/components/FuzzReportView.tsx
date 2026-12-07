import { useEffect, useState } from 'react';
import type { FuzzMove, FuzzPropertyStatus, FuzzReport, FuzzTraceStep } from '../api/generated';
import { fmtDurationMs } from '../lib/format';
import { Badge, CodeBlock, Panel, StatCard, useToast, type BadgeTone } from './Primitives';

function propTone(status: FuzzPropertyStatus): BadgeTone {
  switch (status) {
    case 'Passed':
      return 'ok';
    case 'Failed':
      return 'bad';
    case 'Unreached':
      return 'warn';
  }
}

function moveBadge(mv: FuzzMove): { label: string; tone: BadgeTone; summary: string; detail: string } {
  if ('Action' in mv && mv.Action) {
    return {
      label: 'ACTION',
      tone: 'type',
      summary: `${mv.Action.name}(${mv.Action.args_json ?? ''})`,
      detail: `Model action \`${mv.Action.name}\`\nargs: ${mv.Action.args_json ?? '{}'}`,
    };
  }
  if ('CompleteCmd' in mv && mv.CompleteCmd) {
    const c = mv.CompleteCmd;
    const lat = Math.max(0, c.completed_at_ms - c.created_at_ms);
    return {
      label: 'CMD OK',
      tone: 'ok',
      summary: `#${c.cmd_id} ${c.kind} -> ${c.target} (+${lat}ms)`,
      detail: `cmd_id: #${c.cmd_id}\nkind: ${c.kind}\nsource: ${c.source}\ntarget: ${c.target}\ncreated_at_ms: ${c.created_at_ms}\ncompleted_at_ms: ${c.completed_at_ms} (+${lat}ms)`,
    };
  }
  if ('FailCmd' in mv && mv.FailCmd) {
    const c = mv.FailCmd;
    return {
      label: c.ambiguous ? 'AMBIGUOUS' : 'CMD FAIL',
      tone: 'bad',
      summary: `#${c.cmd_id} ${c.kind}: ${c.error}`,
      detail: `cmd_id: #${c.cmd_id}\nkind: ${c.kind}\nsource: ${c.source}\nambiguous: ${Boolean(c.ambiguous)}\nerror: ${c.error}`,
    };
  }
  if ('DuplicateCmd' in mv && mv.DuplicateCmd) {
    const c = mv.DuplicateCmd;
    return {
      label: 'DUP CMD',
      tone: 'warn',
      summary: `#${c.cmd_id} ${c.kind} redelivered from ${c.source}`,
      detail: `cmd_id: #${c.cmd_id}\nkind: ${c.kind}\nsource: ${c.source}`,
    };
  }
  if ('AdvanceClock' in mv && mv.AdvanceClock) {
    const c = mv.AdvanceClock;
    const alarms = c.fired_alarms ?? [];
    return {
      label: 'CLOCK',
      tone: 'cache',
      summary: `+${c.delta_ms}ms${alarms.length ? ` · ${alarms.length} alarm(s)` : ''}`,
      detail: `delta_ms: +${c.delta_ms}ms\nfired_alarms:\n${alarms.length ? alarms.map((a) => `  - ${a}`).join('\n') : '  (none)'}`,
    };
  }
  if ('EvictDo' in mv && mv.EvictDo) {
    return {
      label: 'EVICT',
      tone: 'mut',
      summary: `cold wake ${mv.EvictDo.key}`,
      detail: `Evicted and re-hydrated DO from serialized bytes: ${mv.EvictDo.key}`,
    };
  }
  return { label: 'STEP', tone: 'neutral', summary: 'unknown move', detail: JSON.stringify(mv) };
}

export function FuzzReportView({
  report,
  wasmHint = 'app.wasm',
}: {
  report: FuzzReport;
  wasmHint?: string;
}) {
  const { copy } = useToast();
  const counterexamples =
    report.counterexamples && report.counterexamples.length > 0
      ? report.counterexamples
      : report.counterexample
        ? [report.counterexample]
        : [];
  const [ceIdx, setCeIdx] = useState(0);
  const safeCeIdx = Math.min(ceIdx, Math.max(0, counterexamples.length - 1));
  const ce = counterexamples[safeCeIdx] ?? null;
  const steps = ce?.minimized_steps ?? [];
  const [stepIdx, setStepIdx] = useState(Math.max(0, steps.length - 1));

  useEffect(() => {
    setCeIdx(0);
  }, [report.seed, report.status, counterexamples.length]);

  useEffect(() => {
    setStepIdx(Math.max(0, steps.length - 1));
  }, [report.seed, report.status, safeCeIdx, steps.length]);

  const activeStep: FuzzTraceStep | null = steps[stepIdx] ?? null;
  const totalFaults =
    report.stats.cmds_failed +
    report.stats.cmds_ambiguous +
    report.stats.cmds_duplicated +
    report.stats.clock_jumps +
    report.stats.evictions;

  const replayCmd = `alakir fuzz ${wasmHint} --seed ${report.seed} --max-steps ${Math.max(report.stats.total_steps, 1)}`;
  const passedProps = report.properties.filter((p) => p.status === 'Passed').length;
  const buckets = report.stats.top_buckets ?? [];
  const maxVisits = Math.max(1, ...buckets.map((b) => b.visits));

  return (
    <div className="fuzz-stack">
      <div className="spark-grid-4">
        <StatCard
          label="Fuzz Verdict"
          delta={report.model_name}
          deltaTone={report.status === 'Passed' ? 'ok' : 'bad'}
          value={
            <Badge tone={report.status === 'Passed' ? 'ok' : 'bad'}>
              {report.status.toUpperCase()}
            </Badge>
          }
          sub={`${passedProps}/${report.properties.length} properties green · ${fmtDurationMs(report.stats.elapsed_ms)}`}
        />
        <StatCard
          label="Exploration"
          delta="UCB1 bandit"
          value={`${report.stats.total_steps} steps`}
          sub={`${report.stats.branches_created} O(1) CoW branches · ${report.stats.unique_buckets} buckets`}
        />
        <StatCard
          label="PendingCmds"
          delta={`${report.stats.actions_run} actions`}
          value={`${report.stats.cmds_completed} ok`}
          sub={`${totalFaults} faults (${report.stats.cmds_failed} fail · ${report.stats.cmds_ambiguous} ambig · ${report.stats.cmds_duplicated} dup)`}
        />
        <StatCard
          label="Deterministic Seed"
          delta="copy replay"
          value={<span className="mono">{report.seed}</span>}
          sub="click to copy local replay cmd"
          onClick={() => copy(replayCmd, 'Replay command')}
        />
      </div>

      {ce && (
        <Panel
          title={
            counterexamples.length > 1
              ? `Counterexamples (${safeCeIdx + 1}/${counterexamples.length}) · ${ce.property_name}`
              : `Counterexample · ${ce.property_name}`
          }
          meta={`shrunk ${ce.original_steps} -> ${steps.length} steps · seed ${ce.seed}`}
          actions={
            <div style={{ display: 'flex', gap: 6 }}>
              <button
                type="button"
                className="btn btn-xs"
                disabled={stepIdx <= 0}
                onClick={() => setStepIdx((i) => Math.max(0, i - 1))}
              >
                ← Prev
              </button>
              <button
                type="button"
                className="btn btn-xs"
                disabled={stepIdx >= steps.length - 1}
                onClick={() => setStepIdx((i) => Math.min(steps.length - 1, i + 1))}
              >
                Next →
              </button>
              <button
                type="button"
                className="btn btn-xs btn-ink"
                onClick={() => copy(replayCmd, 'Replay command')}
              >
                Copy Replay
              </button>
            </div>
          }
        >
          {counterexamples.length > 1 && (
            <div style={{ display: 'flex', gap: 6, flexWrap: 'wrap', marginBottom: 10 }}>
              {counterexamples.map((item, idx) => (
                <button
                  key={item.property_id}
                  type="button"
                  className={`btn btn-xs${idx === safeCeIdx ? ' btn-ink' : ''}`}
                  onClick={() => setCeIdx(idx)}
                >
                  #{idx + 1} {item.property_name} ({item.minimized_steps.length} steps)
                </button>
              ))}
            </div>
          )}
          <div className="fuzz-violation-banner">
            <Badge tone="bad">VIOLATION</Badge>
            <span className="mono">{ce.message}</span>
          </div>
          <div className="fuzz-ce-split">
            <div className="fuzz-trace-list">
              {steps.map((st, idx) => {
                const info = moveBadge(st.mv);
                const isLast = idx === steps.length - 1;
                const isSel = idx === stepIdx;
                return (
                  <div
                    key={`${st.step}-${idx}`}
                    className={`fuzz-trace-row${isSel ? ' selected' : ''}${isLast ? ' is-fail' : ''}`}
                    onClick={() => setStepIdx(idx)}
                  >
                    <span className="mono mut" style={{ fontSize: 10.5 }}>
                      #{st.step}
                    </span>
                    <span className="mono mut" style={{ fontSize: 10.5 }}>
                      +{st.now_ms}ms
                    </span>
                    <Badge tone={info.tone}>{info.label}</Badge>
                    <span className="mono fuzz-trace-summary">{info.summary}</span>
                  </div>
                );
              })}
            </div>

            <div className="fuzz-step-detail">
              {activeStep ? (
                <>
                  <div className="kv-row">
                    <span className="kv-k">Step / Time</span>
                    <span className="kv-v mono">
                      #{activeStep.step} · t={activeStep.now_ms}ms · branch #{activeStep.branch_id}
                    </span>
                  </div>
                  <div className="kv-row">
                    <span className="kv-k">Obs Bucket</span>
                    <span className="kv-v mono">{activeStep.steering_key}</span>
                  </div>
                  <div className="kv-row">
                    <span className="kv-k">In-Flight Cmds</span>
                    <span className="kv-v mono">{activeStep.state_diff?.in_flight_count ?? 0}</span>
                  </div>
                  {activeStep.obs_summary && (
                    <div className="fuzz-obs-note">{activeStep.obs_summary}</div>
                  )}
                  <div className="mono mut" style={{ fontSize: 10, margin: '10px 0 4px' }}>
                    MOVE PAYLOAD
                  </div>
                  <CodeBlock>{moveBadge(activeStep.mv).detail}</CodeBlock>

                  <div className="fuzz-diffs">
                    {(activeStep.state_diff?.do_changes ?? []).length > 0 && (
                      <div>
                        <div className="mono mut" style={{ fontSize: 10, marginBottom: 4 }}>
                          DURABLE OBJECTS
                        </div>
                        {(activeStep.state_diff?.do_changes ?? []).map((line, i) => (
                          <div key={i} className="fuzz-diff-line k-do">
                            {line}
                          </div>
                        ))}
                      </div>
                    )}
                    {(activeStep.state_diff?.db_changes ?? []).length > 0 && (
                      <div>
                        <div className="mono mut" style={{ fontSize: 10, marginBottom: 4 }}>
                          MINI-NEON DB
                        </div>
                        {(activeStep.state_diff?.db_changes ?? []).map((line, i) => (
                          <div key={i} className="fuzz-diff-line k-db">
                            {line}
                          </div>
                        ))}
                      </div>
                    )}
                    {(activeStep.state_diff?.stream_changes ?? []).length > 0 && (
                      <div>
                        <div className="mono mut" style={{ fontSize: 10, marginBottom: 4 }}>
                          STREAMS
                        </div>
                        {(activeStep.state_diff?.stream_changes ?? []).map((line, i) => (
                          <div key={i} className="fuzz-diff-line k-stream">
                            {line}
                          </div>
                        ))}
                      </div>
                    )}
                  </div>
                </>
              ) : (
                <div className="mut">No steps recorded.</div>
              )}
            </div>
          </div>
        </Panel>
      )}

      <div className="grid-2">
        <Panel title="Properties" meta="always · eventually · sometimes">
          <div className="table-wrap">
            <table>
              <thead>
                <tr>
                  <th>Kind</th>
                  <th>Property</th>
                  <th>Status</th>
                  <th style={{ textAlign: 'right' }}>Hits</th>
                </tr>
              </thead>
              <tbody>
                {report.properties.map((p) => (
                  <tr key={p.id}>
                    <td>
                      <Badge tone={p.kind === 'Always' ? 'type' : p.kind === 'Eventually' ? 'cache' : 'neutral'}>
                        {p.kind.toUpperCase()}
                      </Badge>
                    </td>
                    <td>
                      <div>
                        <strong>{p.name}</strong>
                      </div>
                      {p.what && (
                        <div className="mut" style={{ fontSize: 11.5 }}>
                          {p.what}
                        </div>
                      )}
                      {p.violation && (
                        <div className="mono" style={{ fontSize: 11, color: 'var(--bad)', marginTop: 3 }}>
                          {p.violation}
                        </div>
                      )}
                    </td>
                    <td>
                      <Badge tone={propTone(p.status)}>{p.status.toUpperCase()}</Badge>
                    </td>
                    <td className="num mono">
                      {p.hits}
                      {p.first_hit_step != null && (
                        <div className="mut" style={{ fontSize: 10 }}>
                          @{p.first_hit_step}
                        </div>
                      )}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </Panel>

        <Panel title="Bandit State-Space Frontier" meta={`${report.stats.unique_buckets} unique steering buckets`}>
          <div className="panel-body">
            {buckets.length === 0 ? (
              <div className="mut">No steering buckets recorded yet.</div>
            ) : (
              <div className="fuzz-buckets">
                {buckets.map((b) => (
                  <div key={b.key} className="fuzz-bucket-row">
                    <div className="fuzz-bucket-head">
                      <span className="mono" style={{ fontSize: 11.5 }}>
                        {b.key}
                      </span>
                      <span className="mono mut" style={{ fontSize: 10.5 }}>
                        {b.visits} visits · {b.pulls} pulls · r={(b.reward_milli / 1000).toFixed(2)}
                      </span>
                    </div>
                    <div className="fuzz-bucket-track">
                      <div
                        className="fuzz-bucket-fill"
                        style={{ width: `${Math.max(4, Math.round((b.visits / maxVisits) * 100))}%` }}
                      />
                    </div>
                  </div>
                ))}
              </div>
            )}
            <div className="fuzz-fault-pills">
              <Badge tone="ok">Complete {report.stats.cmds_completed}</Badge>
              <Badge tone="bad">Fail {report.stats.cmds_failed}</Badge>
              <Badge tone="bad">Ambiguous {report.stats.cmds_ambiguous}</Badge>
              <Badge tone="warn">Duplicate {report.stats.cmds_duplicated}</Badge>
              <Badge tone="cache">Clock +{report.stats.clock_jumps}</Badge>
              <Badge tone="mut">Evict {report.stats.evictions}</Badge>
            </div>
          </div>
        </Panel>
      </div>
    </div>
  );
}
