import { afterEach, describe, expect, it } from 'bun:test';
import {
  ApiError,
  apiFetch,
  fetchEdgeSession,
  resetAuthRefreshState,
  setAuthToken,
} from '../api/client';

const originalFetch = globalThis.fetch;

afterEach(() => {
  globalThis.fetch = originalFetch;
  setAuthToken('');
  resetAuthRefreshState();
});

describe('Edge Auth silent refresh in apiFetch & fetchEdgeSession', () => {
  it('deduplicates concurrent 401s into a single POST /__alakir_auth/refresh and retries both requests', async () => {
    let refreshCalls = 0;
    let stateCalls = 0;
    let refreshed = false;

    globalThis.fetch = (async (input: RequestInfo | URL, init?: RequestInit) => {
      const url = String(input);
      if (url === '/__alakir_auth/refresh') {
        expect(init?.method).toBe('POST');
        refreshCalls += 1;
        await new Promise((r) => setTimeout(r, 10));
        refreshed = true;
        return new Response(JSON.stringify({ ok: true }), { status: 200 });
      }
      if (url === '/v1/state') {
        stateCalls += 1;
        if (!refreshed) {
          return new Response(JSON.stringify({ error: 'unauthorized' }), { status: 401 });
        }
        return new Response(JSON.stringify({ ok: true, n: stateCalls }), { status: 200 });
      }
      return new Response('not found', { status: 404 });
    }) as typeof fetch;

    const [a, b] = await Promise.all([
      apiFetch<{ ok: boolean }>('GET', '/v1/state'),
      apiFetch<{ ok: boolean }>('GET', '/v1/state'),
    ]);

    expect(a.ok).toBe(true);
    expect(b.ok).toBe(true);
    expect(refreshCalls).toBe(1);
    expect(stateCalls).toBe(4); // 2 initial 401s + 2 retried 200s
  });

  it('does not loop or hammer /__alakir_auth/refresh when unauthenticated', async () => {
    let refreshCalls = 0;
    globalThis.fetch = (async (input: RequestInfo | URL) => {
      const url = String(input);
      if (url === '/__alakir_auth/refresh') {
        refreshCalls += 1;
        return new Response(JSON.stringify({ error: 'no refresh cookie' }), { status: 401 });
      }
      return new Response(JSON.stringify({ error: 'unauthorized' }), { status: 401 });
    }) as typeof fetch;

    await expect(apiFetch('GET', '/v1/state')).rejects.toBeInstanceOf(ApiError);
    await expect(apiFetch('GET', '/v1/state')).rejects.toBeInstanceOf(ApiError);
    expect(refreshCalls).toBe(1); // second 401 suppressed by 15s backoff
  });

  it('fetchEdgeSession transparently refreshes expired access cookie on 401', async () => {
    let refreshed = false;
    globalThis.fetch = (async (input: RequestInfo | URL) => {
      const url = String(input);
      if (url === '/__alakir_auth/refresh') {
        refreshed = true;
        return new Response(JSON.stringify({ ok: true }), { status: 200 });
      }
      if (url === '/__alakir_auth/me') {
        if (!refreshed) return new Response('{}', { status: 401 });
        return new Response(
          JSON.stringify({
            realm: '_cluster',
            user: 'usr_1',
            email: 'marce@dziban.net',
            roles: ['admin'],
            method: 'passkey',
          }),
          { status: 200 },
        );
      }
      return new Response('', { status: 404 });
    }) as typeof fetch;

    const me = await fetchEdgeSession();
    expect(me).toEqual({
      realm: '_cluster',
      user: 'usr_1',
      email: 'marce@dziban.net',
      roles: ['admin'],
      method: 'passkey',
    });
  });
});
