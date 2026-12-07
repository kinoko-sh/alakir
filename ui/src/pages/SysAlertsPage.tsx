import { useMemo, useState } from 'react';
import { apiFetch } from '../api/client';
import type { AlertEventKind, AlertRule, AlertSeverity, AlertTestResponse } from '../api/generated';
import { useAlerts } from '../api/queries';
import { fmtRelMs } from '../lib/format';
import { Badge, CodeBlock, EmptyState, Panel, StatCard, useToast, type BadgeTone } from '../components/Primitives';
import { useTopbar } from '../components/Shell';

const RULE_LABELS: Record<AlertRule, string> = {
  disk_high: 'Disk',
  cpu_high: 'CPU',
  mem_high: 'Memory',
  node_down: 'Node Down',
  service_degraded: 'Service',
  cert_expiring: 'TLS Cert',
  raft_backup_failed: 'Raft Backup',
  job_failed: 'Job',
};

function severityTone(sev: AlertSeverity): BadgeTone {
  return sev === 'critical' ? 'bad' : 'warn';
}

function eventTone(kind: AlertEventKind, sev: AlertSeverity): BadgeTone {
  if (kind === 'resolved') return 'ok';
  if (kind === 'escalated' || sev === 'critical') return 'bad';
  return 'warn';
}

export function SysAlertsPage() {
  const alertsQuery = useAlerts(true, 5000);
  const { toast } = useToast();
  const [testing, setTesting] = useState(false);

  const data = alertsQuery.data;
  const configured = data?.configured ?? false;

  const sendTest = async () => {
    setTesting(true);
    try {
      const res = await apiFetch<AlertTestResponse>('POST', '/v1/alerts/test', {});
      toast(res.message || 'Test alert sent to Slack');
    } catch (e) {
      toast(e instanceof Error ? e.message : String(e));
    } finally {
      setTesting(false);
    }
  };

  const actions = useMemo(
    () => (
      <button
        type="button"
        className="btn"
        disabled={!configured || testing}
        onClick={() => void sendTest()}
      >
        {testing ? 'Sending…' : 'Send test alert'}
      </button>
    ),
    [configured, testing],
  );

  useTopbar(
    <>
      <span className="mut" style={{ fontWeight: 500 }}>
        System
      </span>
      <span className="sep">/</span>
      <span>Alerts</span>
    </>,
    actions,
  );

  if (!data) {
    return <EmptyState>Loading operator alerts…</EmptyState>;
  }

  const active = [...(data.active ?? [])].sort((a, b) => {
    if (a.severity !== b.severity) return a.severity === 'critical' ? -1 : 1;
    return b.started_at_ms - a.started_at_ms;
  });
  const recent = [...(data.recent ?? [])].reverse();
  const criticalCount = active.filter((a) => a.severity === 'critical').length;

  return (
    <>
      <div className="spark-grid-4">
        <StatCard
          label="Active Alerts"
          delta={active.length === 0 ? 'healthy' : `${active.length} firing`}
          deltaTone={active.length === 0 ? 'ok' : 'bad'}
          value={active.length}
          sub="disk, cpu, ram, nodes, services, certs, backups"
        />
        <StatCard
          label="Critical"
          delta={criticalCount > 0 ? '12h repeat' : 'clear'}
          deltaTone={criticalCount > 0 ? 'bad' : 'ok'}
          value={criticalCount}
          sub="auto-escalates warn → crit"
        />
        <StatCard
          label="Slack Webhook"
          delta={configured ? 'connected' : 'unset'}
          deltaTone={configured ? 'ok' : 'bad'}
          value={configured ? 'Ready' : 'Off'}
          sub="secret: alerts/slack_webhook_url"
        />
        <StatCard
          label="Last Evaluated"
          value={data.evaluated_at_ms ? fmtRelMs(data.evaluated_at_ms) : 'pending'}
          sub="leader 30s loop · logged to _telemetry"
        />
      </div>

      {!configured && (
        <Panel title="Enable Slack Notifications">
          <div className="panel-body">
            <p className="mut" style={{ marginTop: 0, marginBottom: 8 }}>
              Set the encrypted cluster secret below to receive Slack alerts (no restart required):
            </p>
            <CodeBlock>
              alakir secret set alerts/slack_webhook_url https://hooks.slack.com/services/YOUR/WEBHOOK/URL
            </CodeBlock>
          </div>
        </Panel>
      )}

      <Panel title="Active Alerts" meta={`${active.length} firing`}>
        <div className="table-wrap">
          <table>
            <thead>
              <tr>
                <th>Severity</th>
                <th>Rule</th>
                <th>Subject</th>
                <th>Summary</th>
                <th>Firing</th>
              </tr>
            </thead>
            <tbody>
              {active.length === 0 ? (
                <tr>
                  <td colSpan={5} className="mut">
                    All cluster checks are healthy.
                  </td>
                </tr>
              ) : (
                active.map((a) => (
                  <tr key={a.id}>
                    <td>
                      <Badge tone={severityTone(a.severity)}>{a.severity}</Badge>
                    </td>
                    <td className="mono">{RULE_LABELS[a.rule] ?? a.rule}</td>
                    <td className="mono">{a.subject}</td>
                    <td>{a.summary}</td>
                    <td className="mono mut">{fmtRelMs(a.started_at_ms)}</td>
                  </tr>
                ))
              )}
            </tbody>
          </table>
        </div>
      </Panel>

      <Panel title="Recent Alert Events" meta={`${recent.length} event(s)`}>
        <div className="table-wrap">
          <table>
            <thead>
              <tr>
                <th>Time</th>
                <th>Event</th>
                <th>Severity</th>
                <th>Subject</th>
                <th>Summary</th>
              </tr>
            </thead>
            <tbody>
              {recent.length === 0 ? (
                <tr>
                  <td colSpan={5} className="mut">
                    No alert transitions recorded since the current leader started.
                  </td>
                </tr>
              ) : (
                recent.map((ev, idx) => (
                  <tr key={`${ev.id}:${ev.ts_ms}:${idx}`}>
                    <td className="mono mut">{fmtRelMs(ev.ts_ms)}</td>
                    <td>
                      <Badge tone={eventTone(ev.kind, ev.severity)}>{ev.kind}</Badge>
                    </td>
                    <td>
                      <Badge tone={severityTone(ev.severity)}>{ev.severity}</Badge>
                    </td>
                    <td className="mono">{ev.subject}</td>
                    <td>{ev.summary}</td>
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
