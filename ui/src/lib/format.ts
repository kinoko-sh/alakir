import type { AllocDesired, AllocObserved, JobStatus, WgIp } from '../api/generated';

export function fmtBytes(bytes: number | null | undefined): string {
  const n = Number(bytes ?? 0);
  if (!Number.isFinite(n) || n <= 0) return '0 B';
  const units = ['B', 'KiB', 'MiB', 'GiB', 'TiB'];
  const i = Math.min(units.length - 1, Math.floor(Math.log(n) / Math.log(1024)));
  const val = n / Math.pow(1024, i);
  return `${val >= 100 || i === 0 ? val.toFixed(0) : val.toFixed(1)} ${units[i]}`;
}

export function fmtUsd(usd: number | null | undefined): string {
  const n = Number(usd ?? 0);
  if (!Number.isFinite(n)) return '$0.00';
  if (n > 0 && n < 0.01) return `$${n.toFixed(4)}`;
  return `$${n.toFixed(2)}`;
}

export function fmtDurationMs(ms: number | null | undefined): string {
  const n = Number(ms ?? 0);
  if (!Number.isFinite(n) || n < 0) return '—';
  if (n < 1) return `${(n * 1000).toFixed(0)}µs`;
  if (n < 1000) return `${n.toFixed(n < 10 ? 1 : 0)}ms`;
  const s = n / 1000;
  if (s < 60) return `${s.toFixed(1)}s`;
  const m = Math.floor(s / 60);
  const rem = Math.round(s % 60);
  return `${m}m ${rem}s`;
}

export function fmtUptime(secs: number | null | undefined): string {
  const s = Math.max(0, Math.floor(Number(secs ?? 0)));
  if (s < 60) return `${s}s`;
  const m = Math.floor(s / 60);
  if (m < 60) return `${m}m`;
  const h = Math.floor(m / 60);
  if (h < 24) return `${h}h ${m % 60}m`;
  const d = Math.floor(h / 24);
  return `${d}d ${h % 24}h`;
}

export function fmtRelMs(tsMs: number | null | undefined, nowMs = Date.now()): string {
  if (!tsMs) return '—';
  const diff = nowMs - tsMs;
  if (Math.abs(diff) < 1000) return 'just now';
  const s = Math.floor(Math.abs(diff) / 1000);
  const label = s < 60 ? `${s}s` : s < 3600 ? `${Math.floor(s / 60)}m` : s < 86400 ? `${Math.floor(s / 3600)}h` : `${Math.floor(s / 86400)}d`;
  return diff >= 0 ? `${label} ago` : `in ${label}`;
}

export function fmtTsNs(tsNs: number | null | undefined): string {
  if (!tsNs) return '—';
  const d = new Date(Math.floor(tsNs / 1e6));
  const pad = (n: number, w = 2) => String(n).padStart(w, '0');
  return `${pad(d.getHours())}:${pad(d.getMinutes())}:${pad(d.getSeconds())}.${pad(d.getMilliseconds(), 3)}`;
}

export function fmtWgIp(ip: WgIp | string | null | undefined): string {
  if (!ip) return '—';
  if (typeof ip === 'string') return ip;
  return ip.join('.');
}

export function fmtAllocDesired(d: AllocDesired | null | undefined): string {
  if (!d) return 'Unknown';
  if (typeof d === 'string') return d;
  if ('Drain' in d) return 'Drain';
  return 'Unknown';
}

export function fmtAllocObserved(o: AllocObserved | null | undefined): string {
  if (!o) return 'Unknown';
  if (typeof o === 'string') return o;
  if ('Unhealthy' in o) return `Unhealthy: ${o.Unhealthy}`;
  return 'Unknown';
}

export function fmtJobStatus(s: JobStatus | null | undefined): string {
  if (!s) return 'Unknown';
  if (typeof s === 'string') return s;
  if ('Running' in s) return 'Running';
  if ('Failed' in s) return `Failed: ${s.Failed}`;
  return 'Unknown';
}

export function decodeBytesUtf8(bytes: number[] | null | undefined): string {
  if (!bytes || !bytes.length) return '';
  try {
    return new TextDecoder().decode(new Uint8Array(bytes));
  } catch {
    return `[${bytes.length} bytes]`;
  }
}

export function decodeBase64Utf8(b64: string | null | undefined): string {
  if (!b64) return '';
  try {
    const bin = atob(b64);
    const bytes = new Uint8Array(bin.length);
    for (let i = 0; i < bin.length; i++) bytes[i] = bin.charCodeAt(i);
    return new TextDecoder().decode(bytes);
  } catch {
    return b64;
  }
}

export function encodeUtf8Base64(text: string): string {
  const bytes = new TextEncoder().encode(text);
  let bin = '';
  for (let i = 0; i < bytes.length; i++) bin += String.fromCharCode(bytes[i]);
  return btoa(bin);
}
