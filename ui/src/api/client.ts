import { useEffect, useRef, useState } from 'react';

const TOKEN_STORAGE_KEY = 'alakir_token';

export function getAuthToken(): string {
  try {
    return localStorage.getItem(TOKEN_STORAGE_KEY) || '';
  } catch {
    return '';
  }
}

export function setAuthToken(token: string): void {
  try {
    const trimmed = token.trim();
    if (trimmed) {
      localStorage.setItem(TOKEN_STORAGE_KEY, trimmed);
    } else {
      localStorage.removeItem(TOKEN_STORAGE_KEY);
    }
  } catch {
    // Ignore storage quota / SSR errors.
  }
}

export class ApiError extends Error {
  readonly status: number;
  constructor(status: number, message: string) {
    super(message);
    this.name = 'ApiError';
    this.status = status;
  }
}

export async function apiFetch<T>(
  method: string,
  path: string,
  body?: unknown,
  signal?: AbortSignal,
): Promise<T> {
  const headers: Record<string, string> = {
    'X-Alakir-Csrf': '1',
  };
  const token = getAuthToken();
  if (token) headers['Authorization'] = `Bearer ${token}`;
  if (body !== undefined) headers['Content-Type'] = 'application/json';

  const res = await fetch(path, {
    method,
    headers,
    body: body !== undefined ? JSON.stringify(body) : undefined,
    signal,
  });
  const text = await res.text();
  let parsed: unknown = null;
  if (text) {
    try {
      parsed = JSON.parse(text);
    } catch {
      parsed = null;
    }
  }
  if (!res.ok) {
    const msg =
      parsed && typeof parsed === 'object' && ('error' in parsed || 'message' in parsed)
        ? String((parsed as { error?: unknown; message?: unknown }).error ?? (parsed as { message?: unknown }).message)
        : `HTTP ${res.status}: ${text.slice(0, 160)}`;
    throw new ApiError(res.status, msg);
  }
  return (parsed !== null ? parsed : text) as T;
}

export interface SseFrame {
  event: string;
  data: string;
  id?: string;
}

/**
 * Pure incremental SSE frame parser (supports LF and CRLF, multi-line `data:`, comments).
 * Returns parsed frames and the remaining buffered tail for the next chunk.
 */
export function parseSseBuffer(buffer: string): { frames: SseFrame[]; rest: string } {
  const normalized = buffer.replace(/\r\n/g, '\n');
  const parts = normalized.split('\n\n');
  const rest = parts.pop() ?? '';
  const frames: SseFrame[] = [];

  for (const rawBlock of parts) {
    if (!rawBlock.trim()) continue;
    let event = 'message';
    let id: string | undefined;
    const dataLines: string[] = [];

    for (const line of rawBlock.split('\n')) {
      if (!line || line.startsWith(':')) continue;
      const colon = line.indexOf(':');
      const field = colon >= 0 ? line.slice(0, colon) : line;
      let val = colon >= 0 ? line.slice(colon + 1) : '';
      if (val.startsWith(' ')) val = val.slice(1);
      if (field === 'event') event = val || 'message';
      else if (field === 'data') dataLines.push(val);
      else if (field === 'id') id = val;
    }

    if (dataLines.length > 0) {
      frames.push({ event, data: dataLines.join('\n'), id });
    }
  }

  return { frames, rest };
}

export type SseStatus = 'idle' | 'connecting' | 'open' | 'error';

export interface UseSseOptions<T> {
  url: string | null;
  enabled: boolean;
  parse?: (raw: string, event: string) => T | null;
  onMessage: (item: T, frame: SseFrame) => void;
  reconnectMs?: number;
}

/**
 * Reusable `fetch`-based SSE hook so Bearer auth headers stay out of query strings,
 * with clean abort on unmount/filter change and exponential reconnect backoff.
 */
export function useSse<T>({
  url,
  enabled,
  parse,
  onMessage,
  reconnectMs = 1500,
}: UseSseOptions<T>): { status: SseStatus; error: string | null } {
  const [status, setStatus] = useState<SseStatus>('idle');
  const [error, setError] = useState<string | null>(null);
  const onMessageRef = useRef(onMessage);
  onMessageRef.current = onMessage;
  const parseRef = useRef(parse);
  parseRef.current = parse;

  useEffect(() => {
    if (!enabled || !url) {
      setStatus('idle');
      setError(null);
      return;
    }

    let stopped = false;
    let retryDelay = reconnectMs;
    let ac: AbortController | null = null;
    let timer: ReturnType<typeof setTimeout> | null = null;

    const connect = async () => {
      if (stopped) return;
      ac = new AbortController();
      setStatus('connecting');
      try {
        const headers: Record<string, string> = { Accept: 'text/event-stream' };
        const token = getAuthToken();
        if (token) headers['Authorization'] = `Bearer ${token}`;

        const resp = await fetch(url, { headers, signal: ac.signal });
        if (!resp.ok || !resp.body) {
          throw new Error(`SSE HTTP ${resp.status}`);
        }
        setStatus('open');
        setError(null);
        retryDelay = reconnectMs;

        const reader = resp.body.getReader();
        const decoder = new TextDecoder();
        let buf = '';
        while (!stopped) {
          const { value, done } = await reader.read();
          if (done) break;
          buf += decoder.decode(value, { stream: true });
          const { frames, rest } = parseSseBuffer(buf);
          buf = rest;
          for (const frame of frames) {
            let item: T | null = null;
            if (parseRef.current) {
              item = parseRef.current(frame.data, frame.event);
            } else {
              try {
                item = JSON.parse(frame.data) as T;
              } catch {
                item = null;
              }
            }
            if (item !== null) {
              onMessageRef.current(item, frame);
            }
          }
        }
      } catch (err) {
        if (stopped || (err instanceof DOMException && err.name === 'AbortError')) return;
        setStatus('error');
        setError(err instanceof Error ? err.message : String(err));
      }

      if (!stopped) {
        const delay = retryDelay;
        retryDelay = Math.min(retryDelay * 1.8, 15_000);
        timer = setTimeout(connect, delay);
      }
    };

    void connect();
    return () => {
      stopped = true;
      ac?.abort();
      if (timer) clearTimeout(timer);
    };
  }, [url, enabled, reconnectMs]);

  return { status, error };
}
